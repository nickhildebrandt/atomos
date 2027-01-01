// SPDX-License-Identifier: Apache-2.0

//! The surfaces the kernel is set by at boot, read as their own readers
//! read them, and the claims they make (decision 0276 points 2 and 3;
//! roadmap M3.164): `sysctl.d`, `modules-load.d` and `modprobe.d`, wherever
//! their readers search them ([`KernelDirectory::searched`]) -- the files
//! atomos's realisers write ([`crate::header`], `kernel_files`) and the
//! ones the image's components ship beside them.
//!
//! **Which files are read, in which order.** Each directory's reader --
//! `systemd-sysctl`, `systemd-modules-load`, kmod's `modprobe` -- reads the
//! files whose names end in `.conf` (kmod's in `.alias` too) and begin with
//! no `.` in every directory it searches; of files of one name, the one in
//! the directory it searches first alone, and none where that one is a
//! link to `/dev/null` (masked); and the files so found in the byte order
//! of their names, whatever directory each is in (sysctl.d(5),
//! modules-load.d(5), modprobe.d(5), "Configuration Directories and
//! Precedence"; kmod 34's `conf_files_filter_out`): [`applied`].
//!
//! **What a line says**, by each reader's own grammar, read once here:
//!
//! | Directory | A line | Read by |
//! |---|---|---|
//! | `sysctl.d` | `<key> = <value>`; `-<key> = <value>`, a failure to set it ignored; `-<key>` alone, the key kept out of every glob's reach; `#` or `;` first a comment; a line ends at a line feed, a carriage return or a NUL | [`sysctl`] |
//! | `modules-load.d` | a module's name; `#` or `;` first a comment; lines ended as `sysctl.d`'s | [`modules_load`] |
//! | `modprobe.d` | `alias`, `blacklist`, `options`, `install`, `remove`, `softdep`, `weakdep`, blanks before the command passed over; a final `\` joins the next line, and a `\` before any other character is taken away; `#` first a comment | [`modprobe`] |
//!
//! A line its reader would pass over as one it cannot read, and one atomos
//! cannot spell in its own words ([`SysctlKey`], [`ModuleName`]), is
//! refused here, naming it ([`Unread`]): what is in these directories
//! sets the kernel at every boot, and a line nobody can say the meaning of
//! is no line to judge as harmless.
//!
//! **What a line claims** ([`Said`]), in decision 0275's objects, live at
//! every boot or on request (decision 0276 point 3):
//!
//! | Line | Object | Value | Liveness |
//! |---|---|---|---|
//! | `<key> = <value>` | `sysctl:<key>` | the value | at every boot, ranked by its file's name |
//! | `-<key>` | `sysctl:<key>` | none: left as the kernel has it | at every boot, ranked by its file's name |
//! | `<module>` in `modules-load.d` | `kmod:<module>` | loaded | at every boot |
//! | `options <module> <options>` | `kmod:<module>#options` | the options | at every boot (when it loads) |
//! | `install <module> false` (or `true`, alone or under `/bin` or `/usr/bin`, or nothing but blanks) | `kmod:<module>` | blocked | on request |
//! | `install <module> <command>` | `kmod:<module>` | the command, run in its place | on request (and at boot, where `modules-load.d` names it) |
//! | `alias <name> <module>` | `kmod:<module>` | loaded | on request |
//! | `blacklist <module>` | `kmod:<module>` | blocked | at every boot |
//! | `alias <pattern> <module>`, of a module `modules-load.d` loads that the pattern covers and no alias leads to itself ([`diverted`]) | `kmod:<loaded>` | the alias's module loaded in its place | at every boot |
//!
//! `blacklist` keeps an alias from leading to a module, and keeps
//! `systemd-modules-load` and udev from loading it by its own name too:
//! both ask libkmod to apply the blacklist (systemd 263,
//! `src/shared/module-util.c`, `module_load_and_warn`,
//! `KMOD_PROBE_APPLY_BLACKLIST`); only `modprobe` asked by hand loads it.
//! An alias's pattern is looked up before the modules themselves (libkmod's
//! `kmod_module_new_from_lookup`), so one that covers a module's own name
//! loads another in its place. A module's options accumulate (decision
//! 0276 point 2), so they meet no other claim; `remove`, `softdep` and
//! `weakdep` decide nothing another holder claims, and are no claim. The
//! block no line here undoes is the kernel's own, `module_blacklist=` on
//! its command line, which atomos's command line carries.
//!
//! Of a key's assignments in `sysctl.d`, only the last in the order the
//! files are applied takes effect -- an assignment of an equal value
//! included -- so a file's line that a later one replaces is no claim at
//! all ([`last_words`]): the value judged is the effective value over the
//! whole tree, never a file's name (decision 0276 point 2).
//!
//! No file is read here: the caller hands in what the tree holds at each
//! path ([`Found`]), as every reader of this crate is handed its texts.

use std::collections::{BTreeMap, BTreeSet};

use atomos_kernel_modules::aliases;
use atomos_kernel_modules::soft::Placement;
use atomos_objects::{Aspect, Invalid, KernelDirectory, ModuleName, Object, SysctlKey};

use crate::footprint::Claim;
use crate::judgement::{Claimed, Liveness, Party};

atomos_error::error! {
    /// A line a reader would not read, or atomos cannot spell: its number in
    /// its file -- of a line `\` joins, the first -- the line, why, and the
    /// name or key atomos cannot spell when that is why.
    #[error("line {number}, {line:?}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unread {
        /// Its number, from 1.
        pub number: usize,
        /// The line, as written.
        pub line: String,
        /// Why it is not read.
        pub why: &'static str,
        /// The name or key in it atomos cannot spell, if that is why.
        #[source]
        pub spelling: Option<Invalid>,
    }
}

/// One assignment of `sysctl.d`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    /// Its line's number, from 1.
    pub number: usize,
    /// The key, in sysctl.d(5)'s dotted spelling.
    pub key: SysctlKey,
    /// The value set, as written with the blanks around it taken away;
    /// none for a key written `-<key>` alone, which keeps it out of every
    /// glob's reach and leaves it as the kernel has it.
    pub value: Option<String>,
    /// Whether a failure to set it is ignored: the key written `-<key>`.
    pub failure_ignored: bool,
}

/// The assignments of a `sysctl.d` file, in its order, as
/// `systemd-sysctl` reads them (systemd 263, `src/sysctl/sysctl.c`,
/// `parse_file`): each line with the blanks around it taken away; nothing
/// of an empty line or of one whose first character is `#` or `;`; the
/// key before the first `=`, the value after it, each with the blanks
/// around it taken away; a `-` before the key a failure ignored; `-<key>`
/// with no `=` the key kept out of every glob.
///
/// # Errors
///
/// [`Unread`] for a line with no `=` and no `-` first, which
/// `systemd-sysctl` passes over, and for a key no [`SysctlKey`] spells --
/// one with a glob's `?` or `[`, for one.
pub fn sysctl(text: &str) -> Result<Vec<Assignment>, Unread> {
    let mut assignments = Vec::new();
    for (number, line) in numbered(text) {
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        let unread = |why: &'static str, spelling: Option<Invalid>| Unread {
            number,
            line: line.to_owned(),
            why,
            spelling,
        };
        let (key, value) = match line.split_once('=') {
            Some((key, value)) => (
                key.trim_matches(WHITESPACE),
                Some(value.trim_matches(WHITESPACE).to_owned()),
            ),
            None if line.starts_with('-') => (line, None),
            None => {
                return Err(unread(
                    "it is no assignment, and systemd-sysctl passes over it",
                    None,
                ));
            }
        };
        let (key, failure_ignored) = match key.strip_prefix('-') {
            Some(key) => (key.trim_matches(WHITESPACE), true),
            None => (key, false),
        };
        let key = SysctlKey::read(key)
            .map_err(|error| unread("atomos spells no such key", Some(error)))?;
        assignments.push(Assignment {
            number,
            key,
            value,
            failure_ignored,
        });
    }
    Ok(assignments)
}

/// The modules a `modules-load.d` file names, each with its line's number,
/// as `systemd-modules-load` reads them (systemd 263,
/// `src/modules-load/modules-load.c`, `apply_file`): each line with the
/// blanks around it taken away, nothing of an empty line or of one whose
/// first character is `#` or `;`, every other line a module's name.
///
/// # Errors
///
/// [`Unread`] for a line no [`ModuleName`] spells.
pub fn modules_load(text: &str) -> Result<Vec<(usize, ModuleName)>, Unread> {
    numbered(text)
        .into_iter()
        .filter(|(_, line)| !line.is_empty() && !line.starts_with(['#', ';']))
        .map(|(number, line)| {
            ModuleName::read(line)
                .map(|name| (number, name))
                .map_err(|error| Unread {
                    number,
                    line: line.to_owned(),
                    why: "atomos spells no such module",
                    spelling: Some(error),
                })
        })
        .collect()
}

/// One command of `modprobe.d`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `alias <name> <module>`: a request for the name loads the module.
    Alias {
        /// The name, a pattern as `fnmatch(3)` reads one, as kmod keeps it:
        /// each `-` outside a set an `_`.
        name: String,
        /// The module.
        module: ModuleName,
    },
    /// `blacklist <module>`: no alias leads to the module, and neither
    /// `systemd-modules-load` nor udev loads it.
    Blacklist(ModuleName),
    /// `options <module> <options>`: what the module is given as it loads.
    Options {
        /// The module.
        module: ModuleName,
        /// The options, as written.
        options: String,
    },
    /// `install <module> <command>`: the command run in place of loading
    /// the module, through `/bin/sh -c`.
    Install {
        /// The module.
        module: ModuleName,
        /// The command.
        command: String,
    },
    /// `remove <module> <command>`: the command run in place of removing
    /// the module.
    Remove {
        /// The module.
        module: ModuleName,
        /// The command.
        command: String,
    },
    /// `softdep <module> pre: <name>... post: <name>...`: what is loaded
    /// around the module.
    Softdep {
        /// The module, a pattern.
        module: String,
        /// What is loaded before and after it.
        placement: Placement,
    },
    /// `weakdep <module> <name>...`: what the module may ask for.
    Weakdep {
        /// The module, a pattern.
        module: String,
        /// The names.
        names: Vec<String>,
    },
}

/// One line of `modprobe.d`: its command and its line's number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandLine {
    /// Its number, from 1; of lines a final `\` joins, the first's.
    pub number: usize,
    /// What it says.
    pub command: Command,
}

/// The commands of a `modprobe.d` file, in its order, as kmod reads them
/// (kmod 34, `libkmod/libkmod-config.c`, `kmod_config_parse`, and
/// `getline_wrapped`): a line ending in `\` joined to the next with the two
/// taken away, and a `\` before any other character taken away; a line read
/// up to a NUL; nothing of an empty line, of one of blanks alone, or of one
/// whose first character is `#`; the command and its words apart at blanks,
/// blanks before the command passed over; the rest of an `options`,
/// `install` or `remove` line after the module, taken whole.
///
/// # Errors
///
/// [`Unread`] for a line kmod passes over as bad -- a command it does not
/// know (a `#` after blanks among them), one it reads no more (`include`,
/// `config`), one short of a word it needs, an alias or a dependency whose
/// sets do not close -- for a final `\` at the end of the text, which kmod reads as a
/// byte no text holds, and for a module's name no [`ModuleName`] spells.
pub fn modprobe(text: &str) -> Result<Vec<CommandLine>, Unread> {
    let mut lines = Vec::new();
    for (number, line) in joined(text)? {
        if line.starts_with('#') {
            continue;
        }
        let unread = |why: &'static str| Unread {
            number,
            line: line.clone(),
            why,
            spelling: None,
        };
        let (command, rest) = word(&line);
        if command.is_empty() {
            continue;
        }
        let module = |text: &str| {
            ModuleName::read(text).map_err(|error| Unread {
                number,
                line: line.clone(),
                why: "atomos spells no such module",
                spelling: Some(error),
            })
        };
        let (named, after) = word(rest);
        let command = match command {
            "alias" => {
                let (target, _) = word(after);
                if named.is_empty() || target.is_empty() {
                    return Err(unread("an alias names a name and a module"));
                }
                let Some(name) = aliases::normalised(named) else {
                    return Err(unread("kmod passes over an alias whose sets do not close"));
                };
                Command::Alias {
                    name,
                    module: module(target)?,
                }
            }
            "blacklist" | "options" | "install" | "remove" | "softdep" | "weakdep"
                if named.is_empty() =>
            {
                return Err(unread("the command names no module"));
            }
            "blacklist" => Command::Blacklist(module(named)?),
            "options" | "install" | "remove" => {
                let module = module(named)?;
                if after.is_empty() {
                    return Err(unread("the command says nothing after its module"));
                }
                let words = after.trim_matches(BLANKS).to_owned();
                match command {
                    "options" => Command::Options {
                        module,
                        options: words,
                    },
                    "install" => Command::Install {
                        module,
                        command: words,
                    },
                    _ => Command::Remove {
                        module,
                        command: words,
                    },
                }
            }
            "softdep" | "weakdep"
                if after.trim_matches(BLANKS).is_empty()
                    || aliases::normalised(named).is_none() =>
            {
                return Err(unread(
                    "kmod passes over a dependency that names no module after its own, or \
                     whose sets do not close",
                ));
            }
            "softdep" => Command::Softdep {
                module: named.to_owned(),
                placement: Placement::of(after),
            },
            "weakdep" => Command::Weakdep {
                module: named.to_owned(),
                names: after.split_whitespace().map(str::to_owned).collect(),
            },
            _ => return Err(unread("kmod knows no such command, or reads it no more")),
        };
        lines.push(CommandLine { number, command });
    }
    Ok(lines)
}

/// A file the tree holds where a directory's reader looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found<'a> {
    /// Where it is, absolute or as an image keys it.
    pub path: &'a str,
    /// What its reader finds there.
    pub body: Body<'a>,
}

/// What a reader finds at a file's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body<'a> {
    /// A file's bytes, read through any link.
    Text(&'a [u8]),
    /// A link to `/dev/null`: the name masked, nothing read of it anywhere.
    Masked,
}

/// The files of `found` the reader of `directory` reads, in the order it
/// applies them, each by its path and its bytes: of those whose names end
/// in `.conf` -- of `modprobe.d`'s, or `.alias` --, begin with no `.`, and
/// that lie straight in a directory it searches, the one of each name in
/// the directory it searches first, unless that one is masked; in the byte
/// order of their names.
#[must_use]
pub fn applied<'a>(
    directory: KernelDirectory,
    found: impl IntoIterator<Item = Found<'a>>,
) -> Vec<(&'a str, &'a [u8])> {
    let mut first: BTreeMap<&'a str, (usize, Body<'a>, &'a str)> = BTreeMap::new();
    for Found { path, body } in found {
        let trimmed = path.trim_start_matches('/');
        let Some((parent, name)) = trimmed.rsplit_once('/') else {
            continue;
        };
        let Some(searched) = directory
            .searched()
            .iter()
            .position(|searched| searched.trim_start_matches('/') == parent)
        else {
            continue;
        };
        let extension = std::path::Path::new(name)
            .extension()
            .and_then(std::ffi::OsStr::to_str);
        let read = match directory {
            KernelDirectory::Modprobe => matches!(extension, Some("conf" | "alias")),
            KernelDirectory::Sysctl | KernelDirectory::ModulesLoad => extension == Some("conf"),
        };
        if name.starts_with('.') || !read {
            continue;
        }
        match first.get(name) {
            Some((earlier, _, _)) if *earlier <= searched => {}
            _ => {
                first.insert(name, (searched, body, path));
            }
        }
    }
    first
        .into_values()
        .filter_map(|(_, body, path)| match body {
            Body::Text(text) => Some((path, text)),
            Body::Masked => None,
        })
        .collect()
}

/// What one line of a file says: where, which object, what value, how
/// live, and its file's rank in its reader's order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Said {
    /// The file it is in, as handed in.
    pub path: String,
    /// Its line's number, from 1.
    pub number: usize,
    /// The object it decides.
    pub object: Object,
    /// The value it sets; none where it leaves the object as the kernel
    /// has it.
    pub value: Option<String>,
    /// How live it is: at every boot, or on request.
    pub liveness: Liveness,
    /// Its file's name, its rank in `sysctl.d(5)`'s order of application;
    /// none in the directories whose lines are no order's.
    pub rank: Option<String>,
}

impl Said {
    /// Its claim, made by `holder` of `party`: exclusive of its object,
    /// valued and ranked as it says.
    #[must_use]
    pub fn claimed<H>(&self, holder: H, party: Party) -> Claimed<H> {
        let claimed = Claimed::new(
            holder,
            party,
            Claim::Exclusive(self.object.clone()),
            self.liveness,
        );
        let claimed = match &self.value {
            Some(value) => claimed.valued(value.clone()),
            None => claimed,
        };
        match &self.rank {
            Some(rank) => claimed.ranked(rank.clone()),
            None => claimed,
        }
    }
}

/// The value an `install` line gives a module: blocked where its command
/// is nothing but blanks, or a program that only fails or only succeeds,
/// run without words -- what a load of the module then does is nothing --,
/// and otherwise the command, run in the module's place.
fn installed(command: &str) -> String {
    const NOTHING: [&str; 7] = [
        "",
        "false",
        "true",
        "/bin/false",
        "/bin/true",
        "/usr/bin/false",
        "/usr/bin/true",
    ];
    if NOTHING.contains(&command) {
        BLOCKED.to_owned()
    } else {
        format!("install {command}")
    }
}

/// The value of a module's presence a line that loads it gives.
pub const LOADED: &str = "loaded";

/// The value of a module's presence a line that keeps it from loading
/// gives, and the kernel's command line's `module_blacklist=`.
pub const BLOCKED: &str = "blocked";

/// What the lines of the file at `path`, of the directory `directory`'s,
/// say, in the file's order.
///
/// # Errors
///
/// [`Unread`] for a text that is no UTF-8, and as each reader
/// ([`sysctl`], [`modules_load`], [`modprobe`]) refuses a line.
pub fn read(directory: KernelDirectory, path: &str, text: &[u8]) -> Result<Vec<Said>, Unread> {
    let text = utf8(text)?;
    let name = path.rsplit('/').next().unwrap_or(path);
    let said = |number, object, value: Option<String>, liveness, rank: Option<&str>| Said {
        path: path.to_owned(),
        number,
        object,
        value,
        liveness,
        rank: rank.map(str::to_owned),
    };
    let presence = |name: ModuleName| Object::KernelModule {
        name,
        aspect: Aspect::Presence,
    };
    Ok(match directory {
        KernelDirectory::Sysctl => sysctl(text)?
            .into_iter()
            .map(|assignment| {
                said(
                    assignment.number,
                    Object::Sysctl(assignment.key),
                    assignment.value,
                    Liveness::AtBoot,
                    Some(name),
                )
            })
            .collect(),
        KernelDirectory::ModulesLoad => modules_load(text)?
            .into_iter()
            .map(|(number, module)| {
                said(
                    number,
                    presence(module),
                    Some(LOADED.to_owned()),
                    Liveness::AtBoot,
                    None,
                )
            })
            .collect(),
        KernelDirectory::Modprobe => modprobe(text)?
            .into_iter()
            .filter_map(|CommandLine { number, command }| match command {
                Command::Options { module, options } => Some(said(
                    number,
                    Object::KernelModule {
                        name: module,
                        aspect: Aspect::Options,
                    },
                    Some(options),
                    Liveness::AtBoot,
                    None,
                )),
                Command::Install { module, command } => Some(said(
                    number,
                    presence(module),
                    Some(installed(&command)),
                    Liveness::Activatable,
                    None,
                )),
                Command::Alias { module, .. } => Some(said(
                    number,
                    presence(module),
                    Some(LOADED.to_owned()),
                    Liveness::Activatable,
                    None,
                )),
                Command::Blacklist(module) => Some(said(
                    number,
                    presence(module),
                    Some(BLOCKED.to_owned()),
                    Liveness::AtBoot,
                    None,
                )),
                Command::Remove { .. } | Command::Softdep { .. } | Command::Weakdep { .. } => None,
            })
            .collect(),
    })
}

/// What the aliases of the `modprobe.d` file at `path` say of the modules
/// `loaded` names: of each whose name an alias's pattern covers, as kmod
/// compares them (each `-` outside a set an `_`, then `fnmatch(3)`), and
/// whose module is another, that its load loads the alias's module in its
/// place, at every boot -- libkmod looks a name up among the
/// configuration's aliases before the modules themselves (kmod 34,
/// `kmod_module_new_from_lookup`). `loaded` leaves out the modules an
/// alias of any file of the configuration leads to themselves
/// ([`led_to_themselves`]): kmod gathers the aliases of every file and
/// loads every module they lead to, so such a module loads beside the
/// other. In the file's order.
///
/// # Errors
///
/// [`Unread`] as [`read`] refuses the file.
pub fn diverted(
    path: &str,
    text: &[u8],
    loaded: &BTreeSet<ModuleName>,
) -> Result<Vec<Said>, Unread> {
    let mut said = Vec::new();
    for (number, name, module) in aliases_of(text)? {
        for covered in loaded
            .iter()
            .filter(|loaded| **loaded != module && aliases::matches(&name, loaded.text()))
        {
            said.push(Said {
                path: path.to_owned(),
                number,
                object: Object::KernelModule {
                    name: covered.clone(),
                    aspect: Aspect::Presence,
                },
                value: Some(format!("{module} {IN_ITS_PLACE}")),
                liveness: Liveness::AtBoot,
                rank: None,
            });
        }
    }
    Ok(said)
}

/// Of the modules `loaded` names, those an alias of the `modprobe.d` file
/// `text` leads to themselves: a name an alias leads to itself loads,
/// whatever another alias of it loads beside it.
///
/// # Errors
///
/// [`Unread`] as [`read`] refuses the file.
pub fn led_to_themselves(
    text: &[u8],
    loaded: &BTreeSet<ModuleName>,
) -> Result<BTreeSet<ModuleName>, Unread> {
    let aliases = aliases_of(text)?;
    Ok(loaded
        .iter()
        .filter(|loaded| {
            aliases
                .iter()
                .any(|(_, name, module)| module == *loaded && aliases::matches(name, loaded.text()))
        })
        .cloned()
        .collect())
}

/// The aliases of the `modprobe.d` file `text`: each line's number, its
/// pattern and its module.
fn aliases_of(text: &[u8]) -> Result<Vec<(usize, String, ModuleName)>, Unread> {
    Ok(modprobe(utf8(text)?)?
        .into_iter()
        .filter_map(|CommandLine { number, command }| match command {
            Command::Alias { name, module } => Some((number, name, module)),
            _ => None,
        })
        .collect())
}

/// What a module's presence is of a load an alias leads elsewhere, after
/// the module loaded instead.
pub const IN_ITS_PLACE: &str = "loaded in its place";

/// `text` as UTF-8; refused at the line, counted by its line feeds, of the
/// first byte that is not.
fn utf8(text: &[u8]) -> Result<&str, Unread> {
    std::str::from_utf8(text).map_err(|error| Unread {
        number: text[..error.valid_up_to()]
            .split(|&byte| byte == b'\n')
            .count(),
        line: String::new(),
        why: "it is no UTF-8",
        spelling: None,
    })
}

/// Of what the files say, in the order their reader applies them, what
/// takes effect: of a kernel parameter's assignments, the last -- each
/// earlier one replaced by it, whatever its value --, and every other
/// line, since a module's lines are no order's. In the order handed in.
#[must_use]
pub fn last_words(said: Vec<Said>) -> Vec<Said> {
    let mut replaced = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for (at, line) in said.iter().enumerate().rev() {
        if matches!(line.object, Object::Sysctl(_)) && !seen.insert(&line.object) {
            replaced.insert(at);
        }
    }
    said.into_iter()
        .enumerate()
        .filter(|(at, _)| !replaced.contains(at))
        .map(|(_, line)| line)
        .collect()
}

/// What systemd takes away around a line and its words (`WHITESPACE`).
const WHITESPACE: [char; 4] = [' ', '\t', '\n', '\r'];

/// What kmod splits a line's words at.
const BLANKS: [char; 2] = [' ', '\t'];

/// The lines of `text` as systemd reads them (systemd 263,
/// `src/basic/fileio.c`, `read_line_full`), each numbered from 1 and with
/// the blanks around it taken away: a line ends at a line feed, a carriage
/// return or a NUL; a line feed and a carriage return right after one
/// another, in either order, end one line, and so does either followed by
/// a NUL.
fn numbered(text: &str) -> Vec<(usize, &str)> {
    /// The kind of line end a byte is, as a bit; none for no end.
    const fn end(byte: u8) -> u8 {
        match byte {
            b'\n' => 1,
            b'\r' => 2,
            0 => 4,
            _ => 0,
        }
    }
    let bytes = text.as_bytes();
    let mut lines = Vec::new();
    let (mut start, mut at) = (0, 0);
    while at < bytes.len() {
        let mut seen = end(bytes[at]);
        if seen == 0 {
            at += 1;
            continue;
        }
        lines.push((lines.len() + 1, text[start..at].trim_matches(WHITESPACE)));
        at += 1;
        while at < bytes.len() && seen & 4 == 0 {
            let next = end(bytes[at]);
            if next == 0 || seen & next != 0 {
                break;
            }
            seen |= next;
            at += 1;
        }
        start = at;
    }
    if start < bytes.len() {
        lines.push((lines.len() + 1, text[start..].trim_matches(WHITESPACE)));
    }
    lines
}

/// The lines of `text` as kmod reads them (kmod 34, `shared/util.c`,
/// `getline_wrapped`), each numbered by its first line: a line ends at a
/// line feed; a `\` before a line feed joins the next line, the two taken
/// away, and a `\` before any other character is taken away and the
/// character kept; a line is read up to a NUL, which ends it as a C string
/// is ended.
fn joined(text: &str) -> Result<Vec<(usize, String)>, Unread> {
    let mut lines = Vec::new();
    let (mut number, mut next) = (1, 1);
    let mut line = String::new();
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        match character {
            '\n' => {
                next += 1;
                lines.push((number, std::mem::take(&mut line)));
                number = next;
            }
            '\\' => match characters.next() {
                Some('\n') => next += 1,
                Some(kept) => line.push(kept),
                None => {
                    return Err(Unread {
                        number,
                        line,
                        why: "kmod reads a final \\ at the end of the text as a byte no text holds",
                        spelling: None,
                    });
                }
            },
            other => line.push(other),
        }
    }
    if !line.is_empty() {
        lines.push((number, line));
    }
    Ok(lines
        .into_iter()
        .map(|(number, mut line)| {
            if let Some(at) = line.find('\0') {
                line.truncate(at);
            }
            (number, line)
        })
        .collect())
}

/// The first word of `text` and what follows it, at blanks, as
/// `strtok_r(..., "\t ", ...)` splits: the blanks before the word taken
/// away, and the one after it.
fn word(text: &str) -> (&str, &str) {
    let text = text.trim_start_matches(BLANKS);
    match text.find(BLANKS) {
        Some(at) => (&text[..at], &text[at + 1..]),
        None => (text, ""),
    }
}

#[cfg(test)]
mod tests {
    use super::{joined, numbered, word};

    /// Verifies: REQ-RESOURCE-68. Technique: partition -- a line alone, two
    /// joined, three joined, a `\` before another character and before
    /// itself, blanks at the end, an empty line, a NUL, a final line with no
    /// line feed, a `\` that ends the text. Oracle: kmod 34's
    /// `getline_wrapped`, which takes a `\` and its line feed away, keeps
    /// the character after any other `\`, numbers a joined line by where it
    /// began, and appends the end of the file after a final `\` as a byte.
    #[test]
    fn a_final_backslash_joins_the_next_line_as_kmod_reads_it() {
        assert_eq!(
            joined("a b \nc\\\nd\\\ne\n\\x\\\\y\n\nnul\0led\nf"),
            Ok(vec![
                (1, "a b ".to_owned()),
                (2, "cde".to_owned()),
                (5, "x\\y".to_owned()),
                (6, String::new()),
                (7, "nul".to_owned()),
                (8, "f".to_owned()),
            ])
        );
        assert_eq!(joined(""), Ok(Vec::new()));
        let unread = joined("a\nf\\").expect_err("a final backslash");
        assert_eq!((unread.number, unread.line.as_str()), (2, "f"));
    }

    /// Verifies: REQ-RESOURCE-68. Technique: partition -- each line end
    /// alone, a line feed and a carriage return in either order, either
    /// with a NUL after it, a NUL with a line feed after it, two line feeds,
    /// blanks around a line, a final line with no end. Oracle: systemd
    /// 263's `read_line_full` (a line ends at a line feed, a carriage
    /// return or a NUL; each kind at most once in a run of them, a NUL
    /// last) and `strstrip` (`WHITESPACE`).
    #[test]
    fn a_line_ends_as_systemd_ends_one() {
        assert_eq!(
            numbered("a\nb\rc\0d\r\ne\n\rf\n\0g\0\nh\n\n \t i \t\nj"),
            vec![
                (1, "a"),
                (2, "b"),
                (3, "c"),
                (4, "d"),
                (5, "e"),
                (6, "f"),
                (7, "g"),
                (8, ""),
                (9, "h"),
                (10, ""),
                (11, "i"),
                (12, "j"),
            ]
        );
        assert_eq!(numbered(""), Vec::new());
    }

    /// Verifies: REQ-RESOURCE-68. Technique: partition -- blanks before,
    /// one or two blanks or a tab after, no blank at all. Oracle:
    /// `strtok_r`'s split at `" \t"`, the rest kept after the one blank it
    /// ends the word at.
    #[test]
    fn a_word_ends_at_a_blank_and_the_rest_keeps_what_follows_it() {
        assert_eq!(word("  options  x"), ("options", " x"));
        assert_eq!(word("a\tb"), ("a", "b"));
        assert_eq!(word("alone"), ("alone", ""));
        assert_eq!(word(""), ("", ""));
    }
}
