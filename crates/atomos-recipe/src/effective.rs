// SPDX-License-Identifier: Apache-2.0

//! The effective switches: what a build took of what its recipe asks, read
//! back from the build's own record and held to the request -- an output
//! of the recipe beside what it installs, read by later steps and never by
//! the host or an image.
//!
//! A build system can take a switch otherwise than asked and still end 0:
//! the kernel's `make olddefconfig` sets a requested symbol whose
//! dependencies are unmet to its default; a meson `auto` feature or an
//! autotools `auto` or `check` default is decided by what the build host
//! happens to hold. So the plan reads, after the build is configured, the
//! record the build system itself writes of what it took ([`Format`], one
//! per build system's kind) and holds every switch the recipe asks to it
//! ([`held`]): each is in the record with its requested value, or the
//! build fails naming the switch, its requested and its effective value --
//! the form of the kernel's `scripts/kconfig/merge_config.sh` in its strict
//! mode ("Value requested for `CONFIG_X` not in final .config", then the
//! requested and the actual value). What the record holds of every value
//! the build took, read, is kept as the recipe's effective switches
//! ([`Effective`]'s lines): not the record itself, whose host, date and
//! paths (a `config.log`'s platform section) would make one build's output
//! differ from another's.
//!
//! | Kind | The record | What a switch is held to |
//! |---|---|---|
//! | `kernel` | `.config` after `make olddefconfig` | its line, `CONFIG_X=y` or `# CONFIG_X is not set` (an absent symbol is not set) |
//! | `meson` | `meson-info/intro-buildoptions.json`, configured with `--buildtype=release -Dauto_features=disabled`, both held | its option's value, an `auto` feature as `auto_features` makes it |
//! | `autotools` | `config.log`, configured with `--enable-option-checking=fatal` | the conditional, definition, output variable, check's result or line of `configure`'s summary the switch names ([`Symbol`]), a definition, an output variable or a result by its value |
//! | `autotools` of Dickey's autoconf | its `config.log`, the script held to taking every switch before it runs | the definition or check's result the switch names |
//! | `make` (OpenSSL) | what `perl configdata.pm --options` prints | its feature, enabled or disabled |
//! | `makefile` | GNU make's data base, as `make --print-data-base` prints it with the switches given | its variable, given on the command line with its value -- not overridden by the Makefile |
//! | `cmake` | `CMakeCache.txt`, configured with `-DCMAKE_BUILD_TYPE=Release`, held | its cache entry's value, of a type the project declared: not `UNINITIALIZED` (given, never declared), and not `INTERNAL` or `STATIC`, which hide it from the user -- `cmake_dependent_option` keeps a value given there while its dependency is unmet and builds with its forced one; a `variable`, which the project reads and declares no entry for, its `UNINITIALIZED` entry as given |
//! | `cargo` | what `cargo tree --prefix none --format '{p}\t{f}'` prints | the root's features |
//! | `configure` (FFmpeg's design) | its headers and make fragments, as `tail -v -n +1` prints them | the definition `CONFIG_N` its header writes for the switch's option, `1` or `0`, or the definition or make variable it names with its value; with a component list, `disable: everything` the set of every component built, as its header of components (`config_components.h`) says it in `CONFIG_<NAME>_<CLASS>` |
//! | `go` | what `go version -m` prints of each program built: Go's own record of its build, which the go command embeds in it | `CGO_ENABLED`, a build tag, a string its link sets (`-X`), and the module whose version or replacement such a string is |
//!
//! Where a record holds no form of a switch it is said so where the switch
//! is planned ([`crate::system::Switch::held`]): OpenSSL's names features,
//! so a value it is given (`--openssldir`) is shown by what the build
//! installs there. Every autotools switch names what of `config.log` it
//! decides: where its package keeps the result in no conditional or
//! definition of its own, the line of the summary `configure` logs last
//! ([`Symbol::Summary`]), so that no switch the build ignores passes. What
//! a switch is held to is worked out as its build is read: a switch whose
//! record could not be named -- an autotools switch without its symbol, a
//! toggle its build system does not spell -- is no switch of any build.
//!
//! What a configuration learnt by running a program it built -- a
//! run-check -- is read from its log and held as well ([`crate::checks`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use super::Layout;
use super::profile::{CMAKE_RELEASE, MESON_RELEASE};
use super::system::{Build, Symbol, Toggle};

/// The record a build system writes of what it took, one per kind of
/// build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Format {
    /// The kernel's `.config`, as `make olddefconfig` leaves it.
    Kconfig,
    /// Meson's `meson-info/intro-buildoptions.json`: every option's value,
    /// the defaults among them.
    Meson,
    /// Autoconf's `config.log`: its output variables -- an automake
    /// conditional among them as `<name>_TRUE` -- `confdefs.h`, the
    /// definitions `config.h` is made of, and the summary `configure` logs
    /// last.
    Autoconf,
    /// Thomas Dickey's autoconf's `config.log` (ncurses's): `confdefs.h` and
    /// the results it logged for its checks; it logs no output variables
    /// and no summary.
    Dickey,
    /// What OpenSSL's `perl configdata.pm --options` prints: every feature,
    /// enabled or disabled with its reason.
    Openssl,
    /// GNU make's data base, as `make --print-data-base` prints it: every
    /// variable make read, each with its origin -- the command line, the
    /// Makefile, an `override` directive, the environment.
    MakeDatabase,
    /// `CMake`'s `CMakeCache.txt`: every cache entry, its type and value.
    Cmake,
    /// What `cargo tree --prefix none --format '{p}\t{f}'` prints: every
    /// crate the build compiles with its features, the root first.
    Cargo,
    /// What `go version -m` prints of each program a Go build made: the
    /// record the go command embeds in every program it links -- its Go,
    /// its modules, and every setting it was built with.
    Go,
    /// The headers and make fragments a configure of FFmpeg's design writes
    /// ([`crate::system::Configure`]), each after the heading `tail -v`
    /// gives it: every `#define` of a header, every plain assignment of a
    /// fragment.
    Configure,
    /// [`Self::Configure`], of a build that builds components one by one
    /// ([`crate::components`]): with the set of every component built.
    Components,
}

impl Format {
    /// The record of a build of `build`'s kind; none where nothing reads
    /// one ([`Build::read`]): the kernel's headers, which take no switch,
    /// and an autotools build that says why its record is unread.
    #[must_use]
    pub fn of(build: &Build) -> Option<Self> {
        match build {
            Build::Autotools(autotools) if build.read() && autotools.dickey().is_some() => {
                Some(Self::Dickey)
            }
            Build::Autotools(_) if build.read() => Some(Self::Autoconf),
            Build::Autotools(_) | Build::Headers(_) => None,
            Build::Kernel(_) => Some(Self::Kconfig),
            Build::Meson(_) => Some(Self::Meson),
            Build::Make(_) => Some(Self::Openssl),
            Build::Makefile(_) => Some(Self::MakeDatabase),
            Build::Cmake(_) => Some(Self::Cmake),
            Build::Cargo(_) => Some(Self::Cargo),
            Build::Go(_) => Some(Self::Go),
            Build::Configure(configure) if configure.components().is_some() => {
                Some(Self::Components)
            }
            Build::Configure(_) => Some(Self::Configure),
        }
    }
}

impl fmt::Display for Format {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Kconfig => "the kernel's .config",
            Self::Meson => "meson's intro-buildoptions.json",
            Self::Autoconf => "autoconf's config.log",
            Self::Dickey => "Dickey autoconf's config.log",
            Self::Openssl => "OpenSSL's configdata.pm --options",
            Self::MakeDatabase => "GNU make's data base",
            Self::Cmake => "CMake's CMakeCache.txt",
            Self::Cargo => "cargo tree's features",
            Self::Go => "Go's build information",
            Self::Configure => "configure's headers and make fragments",
            Self::Components => "configure's headers and make fragments with its components",
        })
    }
}

/// A record, read: each entry the check can hold a switch to, by its key,
/// with its value as the record says it. An entry absent is one the record
/// does not hold -- for the kernel a symbol not set, for autotools a
/// definition not made, for cargo a feature not on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Effective {
    /// The entries, by key.
    pub entries: BTreeMap<String, String>,
}

impl fmt::Display for Effective {
    /// The effective switches as they are kept: an entry a line, its key
    /// and its value apart by a tab, in the keys' order -- the same for the
    /// same values whatever else the record held.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (key, value) in &self.entries {
            writeln!(formatter, "{key}\t{value}")?;
        }
        Ok(())
    }
}

/// Why a record is not one: its line, counting from one, and what is
/// wrong there.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{format}, line {line}: {what}")]
pub struct Unread {
    /// The record's format.
    pub format: Format,
    /// The line.
    pub line: usize,
    /// What is wrong there.
    pub what: String,
}

impl Format {
    /// `text`, a record of this format, read.
    ///
    /// # Errors
    ///
    /// [`Unread`], at the first line that is not one of the format's.
    pub fn read(self, text: &str) -> Result<Effective, Unread> {
        let refused = |line: usize, what: &str| Unread {
            format: self,
            line,
            what: what.to_owned(),
        };
        let entries = match self {
            Self::Kconfig => kconfig(text, refused)?,
            Self::Meson => meson(text, refused)?,
            Self::Autoconf => autoconf(text, refused)?,
            Self::Dickey => dickey(text, refused)?,
            Self::Openssl => openssl(text, refused)?,
            Self::MakeDatabase => make_database(text, refused)?,
            Self::Cmake => cmake(text, refused)?,
            Self::Cargo => cargo(text, refused)?,
            Self::Go => go(text, refused)?,
            Self::Configure => configure(text, refused, false)?,
            Self::Components => configure(text, refused, true)?,
        };
        Ok(Effective { entries })
    }
}

/// Each entry once: a second of the same key refused at its line.
fn insert(
    entries: &mut BTreeMap<String, String>,
    key: String,
    value: String,
    duplicate: impl FnOnce() -> Unread,
) -> Result<(), Unread> {
    if entries.insert(key, value).is_some() {
        return Err(duplicate());
    }
    Ok(())
}

/// Whether `name` is a name a C preprocessor, a shell, Kconfig and `CMake`
/// take: ASCII letters, digits and underscores, not beginning with a digit.
pub(crate) fn identifier(name: &str) -> bool {
    name.bytes()
        .next()
        .is_some_and(|first| !first.is_ascii_digit())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Whether `name` is what a C preprocessor's `#define` names: an
/// identifier, or a function-like macro's identifier and its parameters --
/// identifiers or `...`, apart by commas, none or more -- in parentheses
/// (ISO C, 6.10.1; libxcrypt's `alignas(n)`, `AC_DEFINE_UNQUOTED` of its
/// `zw_alignment.m4`).
fn macro_name(name: &str) -> bool {
    let Some((function, parameters)) = name.split_once('(') else {
        return identifier(name);
    };
    let Some(parameters) = parameters.strip_suffix(')') else {
        return false;
    };
    identifier(function)
        && (parameters.is_empty()
            || parameters
                .split(',')
                .all(|parameter| parameter == "..." || identifier(parameter)))
}

/// Whether `name` is a Kconfig symbol's name: ASCII letters, digits and
/// underscores, a digit first among them (`64BIT`).
fn symbol(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// The kernel's `.config`: `CONFIG_X=value` lines, `# CONFIG_X is not set`
/// lines, other comments and empty lines. A symbol set is an entry, keyed
/// by its name without `CONFIG_`, its line its value; one not set is none.
fn kconfig(
    text: &str,
    refused: impl Fn(usize, &str) -> Unread,
) -> Result<BTreeMap<String, String>, Unread> {
    let mut entries = BTreeMap::new();
    let mut unset = BTreeSet::new();
    for (at, line) in text.lines().enumerate() {
        let line_number = at + 1;
        if let Some(comment) = line.strip_prefix('#') {
            let symbol = comment
                .strip_prefix(" CONFIG_")
                .and_then(|rest| rest.strip_suffix(" is not set"));
            if let Some(symbol) = symbol {
                if !self::symbol(symbol) {
                    return Err(refused(line_number, "a symbol not set names no symbol"));
                }
                if entries.contains_key(symbol) || !unset.insert(symbol.to_owned()) {
                    return Err(refused(line_number, "a symbol said twice"));
                }
            }
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        let Some((symbol, _)) = line
            .strip_prefix("CONFIG_")
            .and_then(|rest| rest.split_once('='))
            .filter(|(symbol, value)| self::symbol(symbol) && !value.is_empty())
        else {
            return Err(refused(
                line_number,
                "neither CONFIG_X=value, # CONFIG_X is not set, a comment nor empty",
            ));
        };
        if unset.contains(symbol) {
            return Err(refused(line_number, "a symbol said twice"));
        }
        insert(&mut entries, symbol.to_owned(), line.to_owned(), || {
            refused(line_number, "a symbol said twice")
        })?;
    }
    Ok(entries)
}

/// The header FFmpeg's configure writes its components in.
const COMPONENT_HEADER: &str = "config_components.h";

/// What of a configure's record a file is, by its name.
#[derive(Clone, Copy)]
pub(crate) enum Recorded {
    /// A C header: `#define` lines, comments and its guard; whether it is
    /// FFmpeg's header of components, `config_components.h`, which its
    /// configure writes apart from its options (`configure:8676-8688@n9.1`).
    Header {
        /// Whether its definitions are components.
        components: bool,
    },
    /// A make fragment: assignments, comments and make's conditionals.
    Fragment,
}

/// What the record file `name` is, by its extension: a header (`.h`), a
/// make fragment (`.mak`, `.mk`), or None for any other file.
pub(crate) fn recorded(name: &str) -> Option<Recorded> {
    match std::path::Path::new(name)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
    {
        Some("h") => Some(Recorded::Header {
            components: name == COMPONENT_HEADER,
        }),
        Some("mak" | "mk") => Some(Recorded::Fragment),
        _ => None,
    }
}

/// A configure's headers and make fragments of FFmpeg's design, as `tail
/// -v -n +1` prints them: each file after a heading `==> <file> <==`, a
/// header's by its `.h`, a fragment's by its `.mak` or `.mk`. A header's
/// `#define NAME value` is an entry `define NAME` -- the last, where a name
/// is defined twice, as the compiler sees it -- beside its comments, its
/// guard (`#ifndef`, `#endif`) and empty lines; any other line is refused,
/// since a definition inside a condition has no one value. A fragment's
/// assignment `NAME=value` is an entry `output NAME` (FFmpeg writes an
/// option off as `!CONFIG_X=yes`, an entry `output !CONFIG_X`), and its
/// `NAME += value` adds to it ([`assigned`]); its other lines -- comments,
/// make's conditionals, `:=` and `?=` assignments, variables named by what
/// is no identifier (`CFLAGS-ffplay`) -- are no entry, as no switch is held
/// to one. Where `components` is
/// asked, the set of every component FFmpeg's header of components,
/// `config_components.h`, defines as `1`
/// ([`crate::components::Class::defined`]; one of a class no list names,
/// as `indev`, by its definition) is the entry `components`; its
/// other headers' `CONFIG_` definitions are options, some named like a
/// component (`CONFIG_FRAME_THREAD_ENCODER`).
fn configure(
    text: &str,
    refused: impl Fn(usize, &str) -> Unread,
    components: bool,
) -> Result<BTreeMap<String, String>, Unread> {
    let mut entries = BTreeMap::new();
    let mut file = None;
    let mut comment = false;
    let mut listed = BTreeSet::new();
    for (at, line) in text.lines().enumerate() {
        let line_number = at + 1;
        if let Some(name) = line
            .strip_prefix("==> ")
            .and_then(|rest| rest.strip_suffix(" <=="))
        {
            file = Some(recorded(name).ok_or_else(|| {
                refused(
                    line_number,
                    "a configure's record is a C header (.h) or a make fragment (.mak, .mk)",
                )
            })?);
            comment = false;
            continue;
        }
        match file {
            None => {
                return Err(refused(
                    line_number,
                    "a line before the first file's heading, ==> <file> <==",
                ));
            }
            Some(Recorded::Header {
                components: of_components,
            }) => {
                header(line, &mut comment, &mut entries).ok_or_else(|| {
                    refused(
                        line_number,
                        "a header's line is a comment, its guard (#ifndef, #endif), empty or \
                         #define NAME value",
                    )
                })?;
                if let Some(name) = of_components
                    .then(|| line.strip_prefix("#define "))
                    .flatten()
                    .and_then(|rest| rest.split(' ').next())
                {
                    listed.insert(format!("define {name}"));
                }
            }
            Some(Recorded::Fragment) => assigned(line, &mut entries),
        }
    }
    if components {
        // A component of no class a list names (FFmpeg's `indev` and
        // `outdev`) stands in the set by its definition, so that a build
        // that took one is held to a set its list never says.
        let mut built = BTreeSet::new();
        let mut unnamed = Vec::new();
        for definition in listed
            .iter()
            .filter(|key| entries.get(*key).is_some_and(|value| value == "1"))
            .filter_map(|key| key.strip_prefix("define "))
        {
            match crate::components::Class::defined(definition) {
                Some(component) => {
                    built.insert(component);
                }
                None => unnamed.push(definition.to_owned()),
            }
        }
        let said = std::iter::once(crate::components::said(&built))
            .chain(unnamed)
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        entries.insert(crate::system::COMPONENTS.to_owned(), said);
    }
    Ok(entries)
}

/// One line of a make fragment, its assignment entered: `NAME=value` sets
/// `output NAME`, `NAME += value` adds the value to it after a space, as
/// make's own `+=` does (libvpx's `ALL_TARGETS += libs`, the targets its
/// `--disable-examples`, `--disable-tools` and `--disable-docs` leave out,
/// `build/make/configure.sh:514-526@v1.17.0`); the value without the
/// spaces before it, as make reads it. Any other line is no entry.
fn assigned(line: &str, entries: &mut BTreeMap<String, String>) {
    let Some((name, value)) = line.split_once('=') else {
        return;
    };
    let value = value.trim_start();
    let (name, added) = match name.trim_end().strip_suffix('+') {
        Some(name) => (name.trim_end(), true),
        None => (name.trim_end(), false),
    };
    if !identifier(name.strip_prefix('!').unwrap_or(name)) {
        return;
    }
    let key = format!("output {name}");
    match entries.get_mut(&key) {
        Some(earlier) if added && !earlier.is_empty() => {
            earlier.push(' ');
            earlier.push_str(value);
        }
        _ => {
            entries.insert(key, value.to_owned());
        }
    }
}

/// One line of a configure's header, its definition entered: whether
/// `comment`, a comment of several lines, goes on after it. None for a line
/// that is not one of a header's.
fn header(line: &str, comment: &mut bool, entries: &mut BTreeMap<String, String>) -> Option<()> {
    let line = line.trim_end();
    if *comment {
        *comment = !line.ends_with("*/");
        return Some(());
    }
    if line.is_empty() {
        return Some(());
    }
    if line.starts_with("/*") {
        *comment = !line.ends_with("*/");
        return Some(());
    }
    if let Some(guard) = line.strip_prefix("#ifndef ") {
        return identifier(guard).then_some(());
    }
    if line == "#endif"
        || line
            .strip_prefix("#endif /*")
            .is_some_and(|rest| rest.ends_with("*/"))
    {
        return Some(());
    }
    let (name, value) = line
        .strip_prefix("#define ")
        .map(|rest| rest.split_once(' ').unwrap_or((rest, "")))
        .filter(|(name, _)| macro_name(name))?;
    entries.insert(format!("define {name}"), value.to_owned());
    Some(())
}

/// One option of meson's `intro-buildoptions.json`: its name and value;
/// meson's other fields (section, type, choices, description) are not what
/// a switch is held to.
#[derive(serde::Deserialize)]
struct MesonOption {
    name: String,
    value: atomos_json::Value,
}

/// Meson's `intro-buildoptions.json`: an array of options, each value as
/// the command line writes it -- a boolean `true` or `false`, a number in
/// decimal, a string as it is, an array of strings joined by commas. A
/// feature no switch names stays `auto` in it, as written: what the build
/// makes of it is `auto_features`'s value, which every meson plan sets to
/// `disabled` and holds (meson's built-in option: "override value of all
/// 'auto' features").
fn meson(
    text: &str,
    refused: impl Fn(usize, &str) -> Unread,
) -> Result<BTreeMap<String, String>, Unread> {
    let options: Vec<MesonOption> = atomos_json::from_str(text).map_err(|error| {
        refused(
            error.line().max(1),
            "not an array of options, each with its name and value",
        )
    })?;
    // The document is read whole before its values are: a value refused is
    // named by its option, and the line is the document's first.
    let mut entries = BTreeMap::new();
    for option in options {
        // An option meson declares has a name: one without names nothing a
        // switch could ask, and an entry keyed by nothing is none.
        if option.name.is_empty() {
            return Err(refused(1, "an option whose name is empty"));
        }
        let named = |what: &str| refused(1, &format!("option {:?}: {what}", option.name));
        let value = match option.value {
            atomos_json::Value::Bool(value) => value.to_string(),
            atomos_json::Value::Number(value) => value.to_string(),
            atomos_json::Value::String(value) => value,
            atomos_json::Value::Array(values) => {
                let strings: Option<Vec<String>> = values
                    .into_iter()
                    .map(|value| match value {
                        atomos_json::Value::String(value) => Some(value),
                        _ => None,
                    })
                    .collect();
                strings
                    .ok_or_else(|| named("an array holds a value that is no string"))?
                    .join(",")
            }
            atomos_json::Value::Null | atomos_json::Value::Object(_) => {
                return Err(named(
                    "its value is none of a boolean, a number, a string or an array",
                ));
            }
        };
        let twice = named("said twice");
        insert(&mut entries, option.name, value, || twice)?;
    }
    Ok(entries)
}

/// Autoconf's section headings in `config.log`, which its exit trap writes
/// last: a line of hyphens, the title, a line of hyphens -- the last such,
/// as the trap writes them after everything `configure` logged. The line of
/// the title.
fn heading(lines: &[&str], title: &str) -> Option<usize> {
    let title = format!("## {title} ##");
    (0..lines.len())
        .rev()
        .find(|&at| lines[at] == title && titled(lines, at))
}

/// Whether the line at `at` is a section's title: framed by lines of
/// hyphens, `## ---- ##`.
fn titled(lines: &[&str], at: usize) -> bool {
    let framed = |line: Option<&&str>| {
        line.and_then(|line| line.strip_prefix("## "))
            .and_then(|rest| rest.strip_suffix(" ##"))
            .is_some_and(|hyphens| !hyphens.is_empty() && hyphens.bytes().all(|byte| byte == b'-'))
    };
    at > 0
        && lines.get(at).is_some_and(|line| line.starts_with("## "))
        && framed(lines.get(at - 1))
        && framed(lines.get(at + 1))
}

/// One line of autoconf's output variables, `NAME='value'`, its value in
/// a shell's single quotes with a quote inside as `'\''`: the name and the
/// value; none for a line that is not one whole.
fn variable(line: &str) -> Option<(&str, String)> {
    let (name, quoted) = line.split_once('=').filter(|(name, _)| identifier(name))?;
    let mut rest = quoted.strip_prefix('\'')?;
    let mut value = String::new();
    loop {
        let end = rest.find('\'')?;
        value.push_str(&rest[..end]);
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Some((name, value));
        }
        rest = after.strip_prefix("\\''")?;
        value.push('\'');
    }
}

/// Autoconf's `config.log`: of what its exit trap writes last, the output
/// variables -- each `X` as `output X` with its value, and an automake
/// conditional `X` as `conditional X` too, `true` where `X_TRUE` is empty
/// and `false` where it is `#` -- and the
/// definitions of `confdefs.h`, each `define X` with its value as written
/// (autoconf's `AC_DEFINE` writes `1` where it is given none); and the
/// summary `configure` logged last ([`summary`]). The tests `configure`
/// ran before are the run-checks' log ([`crate::checks`]); the trap's last
/// sections are the record. The trap sorts the output variables by line
/// (`sort`), so a value of several lines comes apart among the others:
/// a line that is not one `NAME='value'` whole is such a part, and no
/// entry -- every conditional's value is one line.
fn autoconf(
    text: &str,
    refused: impl Fn(usize, &str) -> Unread,
) -> Result<BTreeMap<String, String>, Unread> {
    let lines: Vec<&str> = text.lines().collect();
    let Some(variables) = heading(&lines, "Output variables.") else {
        return Err(refused(
            lines.len().max(1),
            "no section of output variables: configure did not end",
        ));
    };
    // One run of configure: a script that runs itself again in a directory
    // of its own (AX_ENABLE_BUILDDIR's) leaves the log of both, the outer
    // run's last and empty of what the inner one decided.
    let first =
        (0..lines.len()).find(|&at| lines[at] == "## Output variables. ##" && titled(&lines, at));
    if first != Some(variables) {
        return Err(refused(
            variables + 1,
            "the log of a second run of configure: a release that configures itself again in a \
             directory of its own is configured in place (builddir)",
        ));
    }
    let mut entries = BTreeMap::new();
    for (at, line) in lines.iter().enumerate().skip(variables + 2) {
        if titled(&lines, at + 1) {
            break;
        }
        let line_number = at + 1;
        let Some((name, value)) = variable(line) else {
            continue;
        };
        insert(
            &mut entries,
            format!("output {name}"),
            value.clone(),
            || refused(line_number, "an output variable said twice"),
        )?;
        if let Some(conditional) = name.strip_suffix("_TRUE") {
            let state = match value.as_str() {
                "" => "true",
                "#" => "false",
                _ => {
                    return Err(refused(
                        line_number,
                        "a conditional's _TRUE is empty or #, as automake writes it",
                    ));
                }
            };
            // Once: its `_TRUE` said twice is refused above.
            entries.insert(format!("conditional {conditional}"), state.to_owned());
        }
    }
    if let Some(at) = heading(&lines, "confdefs.h.") {
        definitions(&lines, at, &mut entries, &refused)?;
    }
    summary(&lines, &mut entries, &refused)?;
    checked(&lines, &mut entries);
    Ok(entries)
}

/// Thomas Dickey's autoconf's `config.log`: no output variables and no
/// summary, its `confdefs.h` under a title of its own spacing
/// (`## confdefs.h.  ##`), and the results it logged for its checks as
/// GNU's are.
fn dickey(
    text: &str,
    refused: impl Fn(usize, &str) -> Unread,
) -> Result<BTreeMap<String, String>, Unread> {
    let lines: Vec<&str> = text.lines().collect();
    let Some(at) = heading(&lines, "confdefs.h. ") else {
        return Err(refused(
            lines.len().max(1),
            "no section of confdefs.h: configure did not end",
        ));
    };
    let mut entries = BTreeMap::new();
    definitions(&lines, at, &mut entries, &refused)?;
    checked(&lines, &mut entries);
    Ok(entries)
}

/// The definitions of the `confdefs.h` section whose title is at `at`,
/// each `define <name>` with its value, up to `configure: exit`.
fn definitions(
    lines: &[&str],
    at: usize,
    entries: &mut BTreeMap<String, String>,
    refused: &impl Fn(usize, &str) -> Unread,
) -> Result<(), Unread> {
    for (offset, line) in lines.iter().enumerate().skip(at + 2) {
        let line_number = offset + 1;
        if line.starts_with("configure: exit ") {
            break;
        }
        if line.is_empty() || line.starts_with("/*") {
            continue;
        }
        let Some((name, value)) = line
            .strip_prefix("#define ")
            .map(|rest| rest.split_once(' ').unwrap_or((rest, "")))
            .filter(|(name, _)| macro_name(name))
        else {
            return Err(refused(
                line_number,
                "a line of confdefs.h is #define NAME value, or NAME(parameters) for a \
                 function-like macro",
            ));
        };
        // A definition made twice is the C preprocessor's to judge; the
        // record holds the last, which the compiler sees.
        entries.insert(format!("define {name}"), value.to_owned());
    }
    Ok(())
}

/// The results `configure` logged for its checks, each `checked <what>`
/// with its value: a line `configure:<n>: checking <what>` (autoconf's
/// `AC_MSG_CHECKING`), then the next `configure:<n>: result: <value>`
/// (`AC_MSG_RESULT`) -- what lies between, the tests it ran, is no entry.
/// A check made twice keeps the result logged last, which is what the
/// configuration went on with; a result without its check (the summary's
/// start) is none.
fn checked(lines: &[&str], entries: &mut BTreeMap<String, String>) {
    let logged = |line: &str, what: &str| -> Option<String> {
        let (number, rest) = line.strip_prefix("configure:")?.split_once(": ")?;
        if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        rest.strip_prefix(what).map(str::to_owned)
    };
    let mut pending: Option<String> = None;
    for line in lines {
        if let Some(what) = logged(line, "checking ") {
            pending = Some(what);
        } else if let Some(value) = logged(line, "result:")
            && let Some(what) = pending.take()
        {
            let value = value.strip_prefix(' ').unwrap_or(&value).to_owned();
            entries.insert(format!("checked {what}"), value);
        }
    }
}

/// The summary `configure` logs last as its result -- a line
/// `configure:<n>: result:` with nothing after it, then its lines, each
/// indented (util-linux's `Python:`, `Systemd support:`) -- each line
/// `<label>: <value>` an entry `summary <label>`: `no` where its value is
/// empty or `no`, as a summary says a thing not built or not found, and
/// `yes` where it is anything else (`yes`, a path, a version), as it says
/// one used. A line without a colon (a value of several lines) is no
/// entry; a record without a summary has none.
fn summary(
    lines: &[&str],
    entries: &mut BTreeMap<String, String>,
    refused: &impl Fn(usize, &str) -> Unread,
) -> Result<(), Unread> {
    let result = |line: &str| {
        line.strip_prefix("configure:")
            .and_then(|rest| rest.split_once(": "))
            .is_some_and(|(number, rest)| {
                !number.is_empty()
                    && number.bytes().all(|byte| byte.is_ascii_digit())
                    && rest.trim_end() == "result:"
            })
    };
    let Some(start) = (0..lines.len()).rev().find(|&at| result(lines[at])) else {
        return Ok(());
    };
    for (at, line) in lines.iter().enumerate().skip(start + 1) {
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            break;
        }
        let Some((label, value)) = line.trim().split_once(':') else {
            continue;
        };
        let value = match value.trim() {
            "" | "no" => "no",
            _ => "yes",
        };
        insert(
            entries,
            format!("summary {}", label.trim_end()),
            value.to_owned(),
            || refused(at + 1, "a line of the summary said twice"),
        )?;
    }
    Ok(())
}

/// What `perl configdata.pm --options` prints: "Enabled features:" with a
/// feature a line, then "Disabled features:" with a feature, its reason in
/// brackets and its macro a line. Each feature `enabled` or `disabled`; its
/// reason is the record's, kept with it, and not what a switch asks.
fn openssl(
    text: &str,
    refused: impl Fn(usize, &str) -> Unread,
) -> Result<BTreeMap<String, String>, Unread> {
    let mut entries = BTreeMap::new();
    let mut state = None;
    let mut seen = [false, false];
    for (at, line) in text.lines().enumerate() {
        let line_number = at + 1;
        match line {
            "Enabled features:" if !seen[0] && !seen[1] => {
                seen[0] = true;
                state = Some("enabled");
                continue;
            }
            "Disabled features:" if seen[0] && !seen[1] => {
                seen[1] = true;
                state = Some("disabled");
                continue;
            }
            "" => continue,
            _ => {}
        }
        let Some(state) = state else {
            return Err(refused(line_number, "a line before Enabled features:"));
        };
        let feature = line
            .strip_prefix("    ")
            .and_then(|rest| rest.split_whitespace().next())
            .filter(|feature| {
                feature
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && byte != b'[')
            });
        let reasoned = line.contains('[') && line.contains(']');
        let Some(feature) = feature.filter(|_| (state == "disabled") == reasoned) else {
            return Err(refused(
                line_number,
                "a feature is four spaces and its name, a disabled one with its [reason]",
            ));
        };
        insert(&mut entries, feature.to_owned(), state.to_owned(), || {
            refused(line_number, "a feature said twice")
        })?;
    }
    if !seen[1] {
        return Err(refused(
            text.lines().count().max(1),
            "no Disabled features: the options are not whole",
        ));
    }
    Ok(entries)
}

/// Where a variable of make's data base came from, as the comment before
/// it says: of what a switch can be held to, the command line, or an
/// `override` directive of the Makefile, which takes the place of a value
/// the command line gave (GNU make's manual, 6.7 "The override Directive").
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// `# command line`.
    CommandLine,
    /// `# 'override' directive (from '<file>', line <n>)`.
    Override,
    /// Any other: the Makefile, the environment, make's defaults, an
    /// automatic variable -- what no switch gave.
    Other,
}

/// GNU make's data base, as `make --print-data-base` prints it (its
/// `print_variable_data_base`), in the C locale the plan runs it in: of the
/// section `# Variables`, which ends with the line that begins `# variable
/// set hash-table stats`, each variable a comment saying its origin, then
/// its definition -- `NAME = value` (recursive), `NAME := value` (simple),
/// `NAME ::= value` or `NAME :::= value`, or `define NAME` to `endef` for a
/// value of several lines. A variable given on the command line is an
/// entry, `NAME` with its value; one an `override` directive set is an
/// entry whose value says so, so that no switch is held to it; the others
/// -- the Makefile's own, the environment's, make's defaults -- are what no
/// switch gave, and none. What make prints around the data base (its
/// version, the date, `Entering directory`) is not read.
fn make_database(
    text: &str,
    refused: impl Fn(usize, &str) -> Unread,
) -> Result<BTreeMap<String, String>, Unread> {
    let lines: Vec<&str> = text.lines().collect();
    let Some(start) = lines.iter().position(|line| *line == "# Variables") else {
        return Err(refused(
            lines.len().max(1),
            "no section of variables: make printed no data base",
        ));
    };
    let mut entries = BTreeMap::new();
    let mut origin = None;
    let mut at = start + 1;
    loop {
        let Some(line) = lines.get(at) else {
            return Err(refused(
                lines.len(),
                "the section of variables does not end: the data base is not whole",
            ));
        };
        let line_number = at + 1;
        at += 1;
        if line.starts_with("# variable set hash-table stats") {
            break;
        }
        if line.is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix("# ") {
            origin = Some(match comment {
                "command line" => Origin::CommandLine,
                _ if comment.starts_with("'override' directive") => Origin::Override,
                _ => Origin::Other,
            });
            continue;
        }
        let Some(from) = origin.take() else {
            return Err(refused(
                line_number,
                "a variable without the comment that says its origin",
            ));
        };
        if line.starts_with("define ") {
            // A value of several lines, which no command line gives: to its
            // `endef`, and no entry.
            match lines[at..].iter().position(|line| *line == "endef") {
                Some(end) => at += end + 1,
                None => return Err(refused(line_number, "a define without its endef")),
            }
            continue;
        }
        let Some((name, value)) = definition(line) else {
            return Err(refused(
                line_number,
                "a variable is its name, an operator (=, :=, ::= or :::=) and its value",
            ));
        };
        let value = match from {
            Origin::CommandLine => value.to_owned(),
            Origin::Override => format!("{value}, set by an override directive of the Makefile"),
            Origin::Other => continue,
        };
        insert(&mut entries, name.to_owned(), value, || {
            refused(line_number, "a variable said twice")
        })?;
    }
    Ok(entries)
}

/// One definition of make's data base, `NAME = value`: its name and its
/// value -- none for a line that is not one.
fn definition(line: &str) -> Option<(&str, &str)> {
    let (name, rest) = line.split_once(' ')?;
    ["=", ":=", "::=", ":::="].into_iter().find_map(|operator| {
        let after = rest.strip_prefix(operator)?;
        let value = match after.strip_prefix(' ') {
            Some(value) => value,
            None if after.is_empty() => "",
            None => return None,
        };
        (!name.is_empty()).then_some((name, value))
    })
}

/// `CMake`'s `CMakeCache.txt`: `KEY:TYPE=VALUE` entries (a key with a colon
/// in double quotes), `//` and `#` comments, empty lines. An entry of type
/// `UNINITIALIZED` -- a variable given on the command line that the project
/// never declared -- is no option of the project: its value is said as
/// given and never declared ([`undeclared`]), which only a `variable`
/// asks, so that no `set` of an option is held to it. One of
/// type `INTERNAL` or `STATIC` is hidden from the user and not what the
/// build need take: `cmake_dependent_option` (`CMakeDependentOption.cmake`)
/// turns a value given for an option whose dependency is unmet into an
/// `INTERNAL` entry and builds with its forced value, a normal variable
/// the cache does not hold. Its value is said with its type, so that no
/// switch is held to it.
fn cmake(
    text: &str,
    refused: impl Fn(usize, &str) -> Unread,
) -> Result<BTreeMap<String, String>, Unread> {
    let mut entries = BTreeMap::new();
    for (at, line) in text.lines().enumerate() {
        let line_number = at + 1;
        if line.trim().is_empty() || line.starts_with("//") || line.starts_with('#') {
            continue;
        }
        let (key, rest) = match line.strip_prefix('"') {
            Some(quoted) => quoted
                .split_once("\":")
                .ok_or_else(|| refused(line_number, "a quoted key is closed and a type follows"))?,
            None => line
                .split_once(':')
                .ok_or_else(|| refused(line_number, "an entry is KEY:TYPE=VALUE"))?,
        };
        let Some((kind, value)) = rest
            .split_once('=')
            .filter(|(kind, _)| {
                !kind.is_empty() && kind.bytes().all(|byte| byte.is_ascii_uppercase())
            })
            .filter(|_| !key.is_empty())
        else {
            return Err(refused(line_number, "an entry is KEY:TYPE=VALUE"));
        };
        let value = match kind {
            "UNINITIALIZED" => undeclared(value),
            "INTERNAL" | "STATIC" => {
                format!("{value}, an entry of type {kind}, hidden from the user")
            }
            _ => value.to_owned(),
        };
        insert(&mut entries, key.to_owned(), value, || {
            refused(line_number, "an entry said twice")
        })?;
    }
    Ok(entries)
}

/// How the value of a `CMake` cache entry of type `UNINITIALIZED` is said:
/// a variable given on the command line that the project reads without
/// declaring it ([`crate::system::Cmake`]'s `variable`).
fn undeclared(value: &str) -> String {
    format!("{value}, given and never declared")
}

/// What `cargo tree` prints, read by its one reader
/// (`atomos_cargo::tree`): the root's features, each `enabled`, each once.
fn cargo(
    text: &str,
    refused: impl Fn(usize, &str) -> Unread,
) -> Result<BTreeMap<String, String>, Unread> {
    let rows = atomos_cargo::tree::read(text)
        .map_err(|unrowed| refused(unrowed.line, "a line is no crate and its features"))?;
    let Some(root) = rows.first() else {
        return Err(refused(1, "no crate: the tree has no root"));
    };
    let mut entries = BTreeMap::new();
    for feature in root
        .features
        .split(',')
        .filter(|feature| !feature.is_empty())
    {
        insert(
            &mut entries,
            feature.to_owned(),
            "enabled".to_owned(),
            || refused(1, "a feature said twice"),
        )?;
    }
    Ok(entries)
}

/// What `go version -m` prints of each program a Go build made, in Go's
/// own form (`cmd/go/internal/version`, `runtime/debug.BuildInfo.String`):
/// a line `<file>: <its Go>`, then the program's record, each line after a
/// tab -- `path`, the main module (`mod`), each module linked (`dep`, and
/// `=>` where it is replaced), and each setting it was built with, `build
/// KEY=VALUE`, a key quoted as Go quotes a string where it is empty or
/// holds a space, a tab, a line's end, a quote, a backquote or `=`, a value
/// where it holds any of these but `=`.
///
/// The entries are each setting by its key, and what the switches are held
/// to: `go` the Go it was built with; every build tag of `-tags` as `tag
/// <name>`, `enabled`; every string `-ldflags` has the link set as `-X
/// <name>`, its value -- the last where one is set twice, as Go's linker
/// takes it; and every module linked as the build took it: `module <path>`
/// its version -- the replacement's where `go.mod` replaces it -- and
/// `replacement <path>` the path of what replaces it. The go command held
/// each module to the release's `go.sum` as it took it; what a recipe holds
/// of one is the version a string the link sets names
/// ([`crate::system::Module`]). Every program of a build is built alike, so
/// a program whose settings are otherwise than the first's is refused; its
/// modules are those its packages import, so programs differ in which they
/// link, never in the version of one -- one main module, one version each.
fn go(
    text: &str,
    refused: impl Fn(usize, &str) -> Unread,
) -> Result<BTreeMap<String, String>, Unread> {
    let mut first: Option<BTreeMap<String, String>> = None;
    let mut current: Option<(usize, BTreeMap<String, String>)> = None;
    let mut done = |program: Option<(usize, BTreeMap<String, String>)>| {
        let Some((line, entries)) = program else {
            return Ok(());
        };
        match &first {
            None => {
                first = Some(entries);
                Ok(())
            }
            Some(first) if *first == entries => Ok(()),
            Some(_) => Err(refused(line, "a program built otherwise than the first")),
        }
    };
    let mut modules = Modules::default();
    let mut replaced = false;
    for (at, line) in text.lines().enumerate() {
        let line_number = at + 1;
        let Some(said) = line.strip_prefix('\t') else {
            replaced = false;
            modules.settle(&refused)?;
            let version = line
                .rsplit_once(": ")
                .filter(|(file, version)| !file.is_empty() && go_version(version))
                .map(|(_, version)| version)
                .ok_or_else(|| refused(line_number, "a program's line is <file>: <its Go>"))?;
            done(current.take())?;
            current = Some((
                line_number,
                BTreeMap::from([("go".to_owned(), version.to_owned())]),
            ));
            continue;
        };
        let Some((_, entries)) = current.as_mut() else {
            return Err(refused(
                line_number,
                "a line of a program's record before its program",
            ));
        };
        let (word, rest) = said.split_once('\t').unwrap_or((said, ""));
        let follows_replacement = replaced;
        replaced = word == "=>";
        let mut fields = rest.split('\t');
        let (path, version) = (fields.next().unwrap_or(""), fields.next().unwrap_or(""));
        if word == "=>" && !path.is_empty() {
            modules.replaced(line_number, path, version, &refused)?;
            continue;
        }
        modules.settle(&refused)?;
        match word {
            "path" | "mod" if !rest.is_empty() => {}
            "dep" if !path.is_empty() && !version.is_empty() => {
                modules.linked = Some((line_number, path.to_owned(), version.to_owned()));
            }
            // Go ends a replaced module's two lines with an empty one.
            "" if follows_replacement && rest.is_empty() => {}
            "build" => {
                let (key, value) = setting(rest).ok_or_else(|| {
                    refused(
                        line_number,
                        "a setting is KEY=VALUE, a key or value quoted as Go quotes a string",
                    )
                })?;
                go_setting(entries, key, value, |what| refused(line_number, what))?;
            }
            _ => {
                return Err(refused(
                    line_number,
                    "a line of a program's record is path, mod, dep, => or build, with its fields",
                ));
            }
        }
    }
    modules.settle(&refused)?;
    done(current)?;
    let mut entries = first.ok_or_else(|| refused(1, "no program: the record names none"))?;
    entries.extend(modules.entries);
    Ok(entries)
}

/// The modules a Go build's programs link, as their records say them: each
/// once, whichever program links it, since a build's programs share one
/// main module and so one version of each.
#[derive(Default)]
struct Modules {
    /// `module <path>` and `replacement <path>`, with what the build took.
    entries: BTreeMap<String, String>,
    /// The last `dep` line's module -- its line, path and version -- until
    /// the line after it says whether it is replaced.
    linked: Option<(usize, String, String)>,
}

impl Modules {
    /// The module of the last `dep` line taken as it was linked: the line
    /// after it does not replace it.
    fn settle(&mut self, refused: impl Fn(usize, &str) -> Unread) -> Result<(), Unread> {
        match self.linked.take() {
            Some((line, path, version)) => {
                self.entry(line, format!("module {path}"), &version, refused)
            }
            None => Ok(()),
        }
    }

    /// The module of the last `dep` line replaced, at `line`, by `path` at
    /// `version` -- taken instead: at its version or, a directory, none.
    fn replaced(
        &mut self,
        line: usize,
        path: &str,
        version: &str,
        refused: impl Fn(usize, &str) -> Unread,
    ) -> Result<(), Unread> {
        let Some((_, module, _)) = self.linked.take() else {
            return Err(refused(line, "a replacement after no module it replaces"));
        };
        self.entry(line, format!("replacement {module}"), path, &refused)?;
        if version.is_empty() {
            return Ok(());
        }
        self.entry(line, format!("module {module}"), version, &refused)
    }

    /// The entry `key`, `value`, at the record's line `line`: once, or
    /// again as it was.
    fn entry(
        &mut self,
        line: usize,
        key: String,
        value: &str,
        refused: impl Fn(usize, &str) -> Unread,
    ) -> Result<(), Unread> {
        match self.entries.insert(key, value.to_owned()) {
            Some(before) if before != value => Err(refused(
                line,
                "a module two programs link otherwise: at two versions, or replaced by two",
            )),
            _ => Ok(()),
        }
    }
}

/// Whether `version` names a Go release as the go command says it:
/// `go1.26.12`, `go1.27rc1`, printable ASCII after `go1`.
fn go_version(version: &str) -> bool {
    version
        .strip_prefix("go1")
        .is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_graphic()))
}

/// The setting `key`=`value` of a program's record, as its entries: each
/// build tag apart, each string the link sets apart, every other setting by
/// its key.
fn go_setting(
    entries: &mut BTreeMap<String, String>,
    key: String,
    value: String,
    refused: impl Fn(&str) -> Unread,
) -> Result<(), Unread> {
    let twice = || refused("a setting, a tag or a variable said twice");
    match key.as_str() {
        "-tags" => {
            for tag in value.split(',').filter(|tag| !tag.is_empty()) {
                insert(entries, format!("tag {tag}"), "enabled".to_owned(), twice)?;
            }
        }
        "-ldflags" => {
            let words = go_words(&value)
                .ok_or_else(|| refused("-ldflags with a quote that is not closed"))?;
            let mut words = words.iter();
            while let Some(word) = words.next() {
                let set = match word.as_str() {
                    "-X" | "--X" => words.next().map(String::as_str),
                    other => other
                        .strip_prefix("-X=")
                        .or_else(|| other.strip_prefix("--X=")),
                };
                if let Some((name, string)) = set.and_then(|set| set.split_once('=')) {
                    entries.insert(format!("-X {name}"), string.to_owned());
                }
            }
            insert(entries, key, value, twice)?;
        }
        _ => insert(entries, key, value, twice)?,
    }
    Ok(())
}

/// The flags `text` of `-ldflags` as the go command splits them
/// (`cmd/internal/quoted.Split`): apart by spaces, a word in single or
/// double quotes taken whole without them; none where a quote is not
/// closed.
fn go_words(text: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut rest = text.trim_start_matches([' ', '\t', '\n', '\r']);
    while !rest.is_empty() {
        let (word, after) = match rest.chars().next() {
            Some(quote @ ('\'' | '"')) => {
                let inner = &rest[1..];
                let end = inner.find(quote)?;
                (&inner[..end], &inner[end + 1..])
            }
            _ => rest
                .split_once([' ', '\t', '\n', '\r'])
                .unwrap_or((rest, "")),
        };
        words.push(word.to_owned());
        rest = after.trim_start_matches([' ', '\t', '\n', '\r']);
    }
    Some(words)
}

/// A `build` line's `KEY=VALUE`, each unquoted where Go quoted it.
fn setting(text: &str) -> Option<(String, String)> {
    let (key, rest) = if text.starts_with('"') {
        let (key, length) = go_unquoted(text)?;
        (key, text.get(length..)?.strip_prefix('=')?)
    } else {
        let (key, rest) = text.split_once('=')?;
        (key.to_owned(), rest)
    };
    let value = if rest.starts_with('"') {
        let (value, length) = go_unquoted(rest)?;
        (length == rest.len()).then_some(value)?
    } else {
        rest.to_owned()
    };
    (!key.is_empty()).then_some((key, value))
}

/// The Go string quoted at the start of `text` (`strconv.Quote`'s form), and
/// how many bytes its quotes take: its escapes undone -- `\a \b \f \n \r
/// \t \v \\ \"`, `\xHH`, `\uHHHH`, `\UHHHHHHHH` -- or none where it is not one,
/// or holds a byte that is no UTF-8 (`\x80` and above, which Go writes for
/// such a byte): a request is UTF-8 text, so no value of the record that is
/// not can be one asked.
fn go_unquoted(text: &str) -> Option<(String, usize)> {
    let mut out = String::new();
    // Each character's place is counted after the opening quote.
    let mut characters = text.strip_prefix('"')?.char_indices();
    while let Some((at, character)) = characters.next() {
        match character {
            '"' => return Some((out, at + 2)),
            '\\' => {
                let (_, escape) = characters.next()?;
                let digits = match escape {
                    'x' => 2,
                    'u' => 4,
                    'U' => 8,
                    _ => {
                        out.push(match escape {
                            'a' => '\u{7}',
                            'b' => '\u{8}',
                            'f' => '\u{c}',
                            'n' => '\n',
                            'r' => '\r',
                            't' => '\t',
                            'v' => '\u{b}',
                            '\\' | '"' => escape,
                            _ => return None,
                        });
                        continue;
                    }
                };
                let mut code = 0_u32;
                for _ in 0..digits {
                    code = code * 16 + characters.next()?.1.to_digit(16)?;
                }
                if escape == 'x' && code >= 0x80 {
                    return None;
                }
                out.push(char::from_u32(code)?);
            }
            other => out.push(other),
        }
    }
    None
}

/// One switch a recipe asks, as its build's record says it: the entry it
/// is held to and the value it must have there -- none where the record
/// holds no entry for what is asked (a symbol not set, a definition not
/// made, a feature not on).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Requested {
    /// The switch, as the build system spells it: `--disable-nls`.
    pub switch: String,
    /// The record's entry.
    pub key: String,
    /// Its value there.
    pub value: Option<String>,
}

/// Why a record holds no form of a switch.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unheld {
    /// A value given to OpenSSL's `Configure`, whose record names features
    /// only.
    #[error(
        "configdata.pm --options records features, not a value: where the value points is \
         shown by what the build installs there"
    )]
    Valued,
    /// A switch of a build whose record its recipe says is unread
    /// ([`crate::system::Autotools::unread`]).
    #[error("the build's record is unread, as its recipe says why")]
    Unread,
    /// A configure's `disable: everything`, of a recipe not yet read with
    /// its component list ([`crate::read_with`]), whose set it is held to.
    #[error("the build's whole set of components, which its recipe's component list says")]
    Unlisted,
}

/// A kind of build whose record names a switch by the switch's own name --
/// every kind but autotools, whose switches name their symbol ([`Symbol`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Named {
    /// The kernel's `.config`.
    Kernel,
    /// Meson's options.
    Meson,
    /// `CMake`'s cache.
    Cmake,
    /// OpenSSL's features.
    Make,
    /// GNU make's variables.
    Makefile,
    /// Cargo's features.
    Cargo,
    /// Go's build information.
    Go,
}

/// `on` or off, as a record of two words says it.
fn chosen(toggle: &Toggle, enabled: &str, disabled: &str) -> String {
    if toggle.turns_on() { enabled } else { disabled }.to_owned()
}

/// What a switch spelled `spelled` of a build whose record names it asks
/// of that record: the entry of its name, and its value there.
pub(crate) fn named(kind: Named, spelled: &str, toggle: &Toggle) -> Result<Requested, Unheld> {
    let value = match (kind, toggle) {
        (Named::Kernel, Toggle::Disable(_)) => None,
        (Named::Kernel, _) => Some(spelled.to_owned()),
        (Named::Meson | Named::Cmake, Toggle::Set(_, value)) => Some(value.to_string()),
        (Named::Meson | Named::Cmake, Toggle::Clear(_)) => Some(String::new()),
        (Named::Cmake, Toggle::Variable(_, value)) => Some(undeclared(value.as_str())),
        // A Makefile's switch is a variable (`Build`'s spelling refuses
        // every other kind), held to its value.
        (Named::Makefile, _) => toggle.value().map(str::to_owned),
        (Named::Make, Toggle::Set(..)) => return Err(Unheld::Valued),
        (Named::Meson | Named::Make, _) => Some(chosen(toggle, "enabled", "disabled")),
        (Named::Cmake, _) => Some(chosen(toggle, "ON", "OFF")),
        (Named::Cargo, _) => toggle.turns_on().then(|| "enabled".to_owned()),
        (Named::Go, toggle) => {
            let (key, value) = match toggle {
                Toggle::Set(name, value) => (format!("-X {name}"), value.to_string()),
                Toggle::Enable(name, _) | Toggle::Disable(name)
                    if name.as_str() == super::system::CGO =>
                {
                    ("CGO_ENABLED".to_owned(), chosen(toggle, "1", "0"))
                }
                other => (format!("tag {}", other.name()), "enabled".to_owned()),
            };
            return Ok(Requested {
                switch: spelled.to_owned(),
                key,
                value: Some(value),
            });
        }
    };
    Ok(Requested {
        switch: spelled.to_owned(),
        key: toggle.name().to_string(),
        value,
    })
}

/// What an autotools switch spelled `spelled` asks of `config.log`: the
/// conditional, definition, summary line, output variable or check's
/// result `symbol` it decides, and its value there -- every autotools
/// switch has one; what the symbol `records` where the package records it
/// otherwise than the switch says.
pub(crate) fn autotools(spelled: &str, toggle: &Toggle, symbol: Symbol) -> Requested {
    let (key, value) = match symbol {
        Symbol::Conditional(conditional) => (
            format!("conditional {conditional}"),
            Some(chosen(toggle, "true", "false")),
        ),
        // A value the recipe says the definition keeps is what it keeps:
        // the switch makes it (one that turns something off and records a
        // value is refused as it is read).
        Symbol::Define(define, Some(value)) => {
            (format!("define {define}"), Some(value.as_str().to_owned()))
        }
        Symbol::Define(define, None) => (
            format!("define {define}"),
            toggle.turns_on().then(|| "1".to_owned()),
        ),
        Symbol::InverseDefine(define, value) => (
            format!("define {define}"),
            (!toggle.turns_on())
                .then(|| value.map_or_else(|| "1".to_owned(), |value| value.as_str().to_owned())),
        ),
        Symbol::Checked(checked, value) => (
            format!("checked {checked}"),
            Some(value.as_str().to_owned()),
        ),
        Symbol::Summary(label) => (
            format!("summary {label}"),
            Some(chosen(toggle, "yes", "no")),
        ),
        Symbol::Output(variable, value) => (
            format!("output {variable}"),
            Some(value.map_or_else(
                || {
                    toggle
                        .value()
                        .map_or_else(|| chosen(toggle, "yes", "no"), str::to_owned)
                },
                |value| value.as_str().to_owned(),
            )),
        ),
    };
    Requested {
        switch: spelled.to_owned(),
        key,
        value,
    }
}

impl Requested {
    /// The entry and its value as a record of `format` says them:
    /// `conditional BUILD_LIBUUID true`, `define ENABLE_NLS not defined`.
    #[must_use]
    pub fn said(&self, format: Format) -> String {
        let value = word(format, &self.key, self.value.as_deref());
        match format {
            Format::Kconfig => value,
            _ => format!("{} {value}", self.key),
        }
    }

    /// Every switch of `build` its record holds
    /// ([`crate::system::Switch::held`]) -- and, of a Go string that is a
    /// module's version or replacement, that module as the build took it
    /// ([`crate::system::Switch::module`]) -- and what the plan itself asks
    /// of it: meson's `auto_features=disabled` and the release configuration
    /// -- meson's `buildtype=release`, `CMake`'s `CMAKE_BUILD_TYPE=Release`
    /// -- which a project's own `default_options` or a cache entry it
    /// forces could otherwise replace unseen; a Makefile's directory
    /// variables with `layout`'s directories; an autotools build's C
    /// definitions, with the `CPPFLAGS` its log keeps. The build type is held, not
    /// the flags a project sets for it. A switch the record holds no form
    /// of, as its recipe says, is passed over; a configure's whole set of
    /// components, of a recipe not read with its list ([`Unheld::Unlisted`]),
    /// is held to none, and fails the hold.
    #[must_use]
    pub fn all(build: &Build, layout: &Layout) -> Vec<Self> {
        // The plan's own option, as it passes it, and the entry and value
        // its record keeps of it.
        let passed = |switch: &str, key: &str, value: &str| Self {
            switch: switch.to_owned(),
            key: key.to_owned(),
            value: Some(value.to_owned()),
        };
        let mut requested: Vec<Self> = match build {
            Build::Meson(_) => vec![
                passed(MESON_RELEASE, "buildtype", "release"),
                passed("-Dauto_features=disabled", "auto_features", "disabled"),
            ],
            Build::Cmake(_) => vec![passed(CMAKE_RELEASE, "CMAKE_BUILD_TYPE", "Release")],
            Build::Makefile(makefile) => (makefile.directories().iter())
                .map(|directory| Self {
                    switch: directory.spelled(layout),
                    key: directory.variable.to_string(),
                    value: Some(directory.value(layout)),
                })
                .collect(),
            // The licence a configure of FFmpeg's design records for its
            // build: held, so that a component under another fails it.
            Build::Configure(configure) => (configure.licence().iter())
                .map(|licence| licence.requested())
                .collect(),
            // The definitions an autotools build is given in `CPPFLAGS`,
            // held to the value its log keeps of them.
            Build::Autotools(autotools) => (autotools.definitions().iter())
                .map(|definitions| definitions.requested())
                .collect(),
            _ => Vec::new(),
        };
        for switch in build.switches() {
            match switch.held() {
                Ok(asked) => requested.push(asked.clone()),
                // The whole set of components, which nothing says until
                // the recipe is read with its list: held to none, which the
                // record's set never is, so that the hold fails rather than
                // passes it over.
                Err(Unheld::Unlisted) => requested.push(Self {
                    switch: switch.spelled().to_owned(),
                    key: crate::system::COMPONENTS.to_owned(),
                    value: None,
                }),
                Err(Unheld::Valued | Unheld::Unread) => {}
            }
            requested.extend(switch.module().cloned());
        }
        requested
    }
}

/// A switch the build took otherwise than asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Difference {
    /// The switch, as the build system spells it.
    pub switch: String,
    /// What the recipe asks, as the record says it.
    pub requested: String,
    /// What the build took, as the record says it.
    pub effective: String,
}

impl fmt::Display for Difference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}: requested {}, effective {}",
            self.switch, self.requested, self.effective
        )
    }
}

/// The word `format` says the value `value` of `key` with -- or its
/// absence.
fn word(format: Format, key: &str, value: Option<&str>) -> String {
    match (format, value) {
        (Format::Autoconf | Format::Dickey | Format::Configure | Format::Components, Some(""))
            if key.starts_with("define ") =>
        {
            "defined as nothing".to_owned()
        }
        // A string option set to nothing (`clear`), said so that it reads
        // as a value and no line ends in a space.
        (Format::Meson | Format::Cmake, Some("")) => "''".to_owned(),
        (_, Some(value)) => value.to_owned(),
        (Format::Kconfig, None) => format!("# CONFIG_{key} is not set"),
        (Format::Autoconf | Format::Dickey | Format::Configure | Format::Components, None)
            if key.starts_with("define ") =>
        {
            "not defined".to_owned()
        }
        (Format::Components, None) if key == crate::system::COMPONENTS => {
            "unknown until the recipe is read with its component list".to_owned()
        }
        (Format::Cargo, None) => "not enabled".to_owned(),
        (Format::Go, None) if key.starts_with("tag ") => "not enabled".to_owned(),
        (_, None) => format!("absent from {format}"),
    }
}

/// Each switch of `requested` whose entry in `effective` is not its value:
/// none where the build took every one as asked.
#[must_use]
pub fn differences(
    format: Format,
    requested: &[Requested],
    effective: &Effective,
) -> Vec<Difference> {
    requested
        .iter()
        .filter_map(|asked| {
            let took = effective.entries.get(&asked.key).map(String::as_str);
            (took != asked.value.as_deref()).then(|| Difference {
                switch: asked.switch.clone(),
                requested: word(format, &asked.key, asked.value.as_deref()),
                effective: word(format, &asked.key, took),
            })
        })
        .collect()
}

/// Why a build's effective switches are refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// The record is not one of its format.
    #[error("the build's record of its switches cannot be read")]
    Unread(#[from] Unread),
    /// A build whose record nothing reads ([`Build::read`]).
    #[error("the build has no record that is read: a {0} build")]
    Unrecorded(&'static str),
    /// The build took switches otherwise than asked.
    #[error(
        "requested and effective switches differ -- {}",
        .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
    )]
    Differs(Vec<Difference>),
}

/// The record `text` of a build of `build`, read and held to every entry
/// `asked` -- the recipe's own switches' ([`Requested::all`]) where they
/// are passed, and a toolchain pass's after them, as the plan's hold step
/// asks them: the effective switches, where the build took each as asked.
/// Of configure's output variables and the answers it logged, only those a
/// switch is held to are kept: the rest -- every path found, every limit
/// measured -- says the host as much as the build.
///
/// # Errors
///
/// [`Refused`]: a record that is not one, or each switch the build took
/// otherwise, with its requested and its effective value.
pub fn held(build: &Build, asked: &[Requested], text: &str) -> Result<Effective, Refused> {
    let format = Format::of(build).ok_or(Refused::Unrecorded(build.kind()))?;
    held_to(format, asked, text)
}

/// [`held`], for a record of `format`: what a plan's hold step asks where
/// it carries the format and not the build ([`crate::plan::Step::Hold`]).
///
/// # Errors
///
/// As [`held`].
pub fn held_to(format: Format, asked: &[Requested], text: &str) -> Result<Effective, Refused> {
    let mut effective = format.read(text)?;
    let differ = differences(format, asked, &effective);
    if differ.is_empty() {
        effective.entries.retain(|key, _| {
            !(key.starts_with("output ") || key.starts_with("checked "))
                || asked.iter().any(|entry| entry.key == *key)
        });
        Ok(effective)
    } else {
        Err(Refused::Differs(differ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;

    use proptest::prelude::{prop, prop_assert_eq, proptest};

    use super::{Difference, Effective, Format, Refused, Requested, Unheld, differences, held};
    use crate::LAYOUT;
    use crate::system::Build;

    fn build(text: &str) -> Build {
        atomos_yaml::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// A build of `kind` with `switches`, each `toggle: name`, its
    /// citation and reason, and `extra` lines (an autotools symbol).
    fn switched(kind: &str, switches: &[(&str, &str)], extra: &str) -> Build {
        let mut text = format!("{}  switches:\n", header(kind));
        for (toggle, name) in switches {
            let _ = write!(
                text,
                "    - {toggle}: {name}\n      verified_in: [a:1]\n      reason: {{row: M24.2}}\n{extra}"
            );
        }
        build(&text)
    }

    /// The first lines of a build of `kind`, without its switches: a
    /// kernel's names the configuration it starts from.
    fn header(kind: &str) -> String {
        if kind == "kernel" {
            format!(
                "kernel:\n  configuration:\n    file: a.config\n    sha256: {}\n    from: a\n",
                "0".repeat(64)
            )
        } else {
            format!("{kind}:\n")
        }
    }

    fn entries(pairs: &[(&str, &str)]) -> Effective {
        Effective {
            entries: pairs
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
        }
    }

    /// Requirement: a symbol the kernel's configuration asks that
    /// `olddefconfig` set otherwise -- `=y` asked, its dependencies unmet,
    /// not set after -- fails the build naming the symbol, its requested and
    /// its effective value, and one taken as asked passes (brief
    /// recipeeffective, item 2; test 1). Technique: boundary -- each side of
    /// each value a symbol can be asked: set and absent, `y` and `m`, not set
    /// and set. Oracle: `scripts/kconfig/merge_config.sh`'s strict rule
    /// ("Value requested for `CONFIG_X` not in final .config", the requested
    /// and the actual value); an absent symbol is not set, as Kconfig reads
    /// it.
    #[test]
    fn a_kernel_symbol_olddefconfig_set_otherwise_is_refused_by_its_two_values() {
        let kernel = switched(
            "kernel",
            &[
                ("enable", "DEBUG_INFO_BTF"),
                ("enable", "TLS"),
                ("disable", "MODULES"),
                ("disable", "KEXEC"),
            ],
            "",
        );
        let effective = "#\n# Automatically generated file; DO NOT EDIT.\n#\nCONFIG_TLS=y\n\
                         # CONFIG_MODULES is not set\n# CONFIG_DEBUG_INFO is not set\n";
        let Err(Refused::Differs(differ)) =
            held(&kernel, &Requested::all(&kernel, &LAYOUT), effective)
        else {
            panic!("the BTF symbol olddefconfig left unset is refused");
        };
        assert_eq!(
            differ,
            [Difference {
                switch: "CONFIG_DEBUG_INFO_BTF=y".to_owned(),
                requested: "CONFIG_DEBUG_INFO_BTF=y".to_owned(),
                effective: "# CONFIG_DEBUG_INFO_BTF is not set".to_owned(),
            }]
        );
        assert_eq!(
            Refused::Differs(differ).to_string(),
            "requested and effective switches differ -- CONFIG_DEBUG_INFO_BTF=y: requested \
             CONFIG_DEBUG_INFO_BTF=y, effective # CONFIG_DEBUG_INFO_BTF is not set"
        );
        // A module where built in was asked, and a symbol set where it was
        // to be off.
        let other = "CONFIG_DEBUG_INFO_BTF=y\nCONFIG_TLS=m\nCONFIG_MODULES=y\n";
        let Err(Refused::Differs(differ)) = held(&kernel, &Requested::all(&kernel, &LAYOUT), other)
        else {
            panic!("refused");
        };
        let said: Vec<String> = differ.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "CONFIG_TLS=y: requested CONFIG_TLS=y, effective CONFIG_TLS=m",
                "# CONFIG_MODULES is not set: requested # CONFIG_MODULES is not set, effective \
                 CONFIG_MODULES=y",
            ]
        );
        let taken = "CONFIG_DEBUG_INFO_BTF=y\nCONFIG_TLS=y\n# CONFIG_MODULES is not set\n";
        let kept = held(&kernel, &Requested::all(&kernel, &LAYOUT), taken).expect("taken as asked");
        assert_eq!(kept.entries.len(), 2);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: the check refuses exactly the switches whose entry
        /// differs from what is asked and passes a record that holds every one
        /// (brief recipeeffective, test 2). Technique: property over random
        /// requested and effective sets. Oracle: set equality on the requested
        /// keys -- a key differs where the record's value, or its absence, is
        /// not the one asked.
        #[test]
        fn the_check_refuses_exactly_the_keys_that_differ(
            asked in prop::collection::btree_map("[a-e]", prop::option::of("[xy]"), 0..5),
            took in prop::collection::btree_map("[a-g]", "[xy]", 0..7),
        ) {
            let requested: Vec<Requested> = asked
                .iter()
                .map(|(key, value)| Requested {
                    switch: format!("-D{key}"),
                    key: key.clone(),
                    value: value.clone(),
                })
                .collect();
            let effective = Effective { entries: took.clone() };
            let refused: Vec<String> = differences(Format::Meson, &requested, &effective)
                .into_iter()
                .map(|difference| difference.switch)
                .collect();
            let expected: Vec<String> = asked
                .iter()
                .filter(|(key, value)| took.get(*key) != value.as_ref())
                .map(|(key, _)| format!("-D{key}"))
                .collect();
            prop_assert_eq!(refused, expected);
            let equal: Vec<Requested> = took
                .iter()
                .map(|(key, value)| Requested {
                    switch: key.clone(),
                    key: key.clone(),
                    value: Some(value.clone()),
                })
                .collect();
            prop_assert_eq!(differences(Format::Meson, &equal, &effective), Vec::new());
        }
    }

    /// Requirement: each kind's switch is held to the entry its record
    /// gives it, with the value that switch asks, and a switch its record
    /// holds no form of says why (brief recipeeffective, item 2). Technique:
    /// decision table over kind and toggle. Oracle: each record's form --
    /// meson's feature values, `CMake`'s `ON`/`OFF`, configdata.pm's
    /// enabled and disabled features, automake's conditionals, a
    /// definition of `config.h`, cargo's features, Kconfig's lines.
    #[test]
    fn each_kind_holds_a_switch_to_its_record_s_entry() {
        let said = |build: &Build| -> Vec<String> {
            Requested::all(build, &LAYOUT)
                .iter()
                .map(|requested| requested.said(Format::of(build).expect("a read record")))
                .collect()
        };
        let toggles = [("enable", "a"), ("disable", "b")];
        assert_eq!(
            said(&switched("meson", &toggles, "")),
            [
                "buildtype release",
                "auto_features disabled",
                "a enabled",
                "b disabled"
            ]
        );
        assert_eq!(
            said(&switched("cmake", &toggles, "")),
            ["CMAKE_BUILD_TYPE Release", "a ON", "b OFF"]
        );
        assert_eq!(
            said(&switched("kernel", &toggles, "")),
            ["CONFIG_a=y", "# CONFIG_b is not set"]
        );
        let valued = |kind: &str| {
            build(&format!(
                "{}  switches:\n    - set: c\n      value: v\n      verified_in: [a:1]\n      \
                 reason: {{row: M24.2}}\n",
                header(kind)
            ))
        };
        assert_eq!(
            said(&valued("meson")),
            ["buildtype release", "auto_features disabled", "c v"]
        );
        assert_eq!(said(&valued("cmake")), ["CMAKE_BUILD_TYPE Release", "c v"]);
        assert_eq!(said(&valued("kernel")), ["CONFIG_c=\"v\""]);
        let cargo = build(
            "cargo:\n  directory: x\n  switches:\n    - enable: gz\n      verified_in: [a:1]\n      \
             reason: {row: M24.2}\n    - disable: default\n      verified_in: [a:1]\n      reason: \
             {row: M24.2}\n",
        );
        assert_eq!(said(&cargo), ["gz enabled", "default not enabled"]);
        let make = "make:\n  configure: Configure\n  platform:\n    name: linux-x86_64\n    \
                    verified_in: [a:1]\n  install:\n    targets: [install_sw]\n    verified_in: \
                    [a:2]\n  switches:\n";
        let reason = "      verified_in: [a:1]\n      reason: {row: M24.2}\n";
        let make = build(&format!(
            "{make}    - enable: a\n{reason}    - disable: b\n{reason}    - set: openssldir\n      \
             value: /etc/ssl\n{reason}"
        ));
        assert_eq!(said(&make), ["a enabled", "b disabled"]);
        assert_eq!(make.switches()[2].held(), Err(&Unheld::Valued));
        assert!(atomos_error::said(&Unheld::Valued).contains("records features, not a value"));
        let autotools = build(&format!(
            "autotools:\n  switches:\n    - enable: a\n{reason}      conditional: BUILD_A\n    - \
             without: b\n{reason}      conditional: HAVE_B\n    - with: c\n{reason}      define: \
             HAVE_C\n    - disable: d\n{reason}      define: ENABLE_D\n    - without: e\n{reason}      \
             summary: E support\n"
        ));
        assert_eq!(
            said(&autotools),
            [
                "conditional BUILD_A true",
                "conditional HAVE_B false",
                "define HAVE_C 1",
                "define ENABLE_D not defined",
                "summary E support no",
            ]
        );
    }

    /// Requirement: each record is read whole, as its build system writes
    /// it (brief recipeeffective, item 2: "each record format atomos reads
    /// is a parser"). Technique: equivalence partitioning -- one
    /// well-formed record of each format, with each form of entry it holds.
    /// Oracle: each format's own definition: Kconfig's `.config` lines,
    /// meson's introspection array, autoconf's exit trap in `configure`,
    /// `configdata.pm`'s printer, `CMake`'s cache syntax, cargo tree's
    /// `{p}\t{f}`.
    #[test]
    fn each_record_of_its_format_is_read_whole() {
        let read = |format: Format, text: &str| -> BTreeMap<String, String> {
            format.read(text).expect("a record").entries
        };
        let pairs = |list: &[(&str, &str)]| -> BTreeMap<String, String> {
            list.iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect()
        };
        assert_eq!(
            read(
                Format::Kconfig,
                "# c\n\nCONFIG_A=y\nCONFIG_B=\"x y\"\n# CONFIG_C is not set\n"
            ),
            pairs(&[("A", "CONFIG_A=y"), ("B", "CONFIG_B=\"x y\"")])
        );
        assert_eq!(
            read(
                Format::Meson,
                r#"[{"name":"a","type":"feature","value":"enabled","section":"user"},
                    {"name":"b","type":"boolean","value":true},
                    {"name":"c","type":"integer","value":3},
                    {"name":"d","type":"array","value":["x","y"]},
                    {"name":"e","type":"combo","value":"auto"},
                    {"name":"f","type":"feature","value":"auto"},
                    {"name":"auto_features","type":"feature","value":"disabled"}]"#
            ),
            pairs(&[
                ("a", "enabled"),
                ("auto_features", "disabled"),
                ("b", "true"),
                ("c", "3"),
                ("d", "x,y"),
                ("e", "auto"),
                ("f", "auto"),
            ])
        );
        let options = "\nEnabled features:\n\n    asm\n    ktls\n\nDisabled features:\n\n    \
                       aria                [option]   OPENSSL_NO_ARIA\n    md2                 \
                       [default]  OPENSSL_NO_MD2 (skip crypto/md2)\n";
        assert_eq!(
            read(Format::Openssl, options),
            pairs(&[
                ("aria", "disabled"),
                ("asm", "enabled"),
                ("ktls", "enabled"),
                ("md2", "disabled")
            ])
        );
        let cache = "# This is the CMakeCache file.\n\n//A switch\nA:BOOL=ON\n\
                     \"B:C\":STRING=x=y\nU:UNINITIALIZED=ON\nCMAKE_X:INTERNAL=1\nS:STATIC=2\n";
        assert_eq!(
            read(Format::Cmake, cache),
            pairs(&[
                ("A", "ON"),
                ("B:C", "x=y"),
                (
                    "CMAKE_X",
                    "1, an entry of type INTERNAL, hidden from the user"
                ),
                ("S", "2, an entry of type STATIC, hidden from the user"),
                ("U", "ON, given and never declared"),
            ])
        );
        assert_eq!(
            read(
                Format::Cargo,
                "libz-rs-sys-cdylib v0.6.10 (/source/x)\tc-allocator,gz\nlibc v0.2.172\tdefault\n"
            ),
            pairs(&[("c-allocator", "enabled"), ("gz", "enabled")])
        );
        assert_eq!(read(Format::Cargo, "a v1.0.0\t\n"), BTreeMap::new());
    }

    /// GNU make's data base is read for the variables the command line gave, an
    /// `override` directive's said so that no switch is held to it, and nothing
    /// else of it -- the Makefile's own, the environment's, make's defaults,
    /// what lies outside its section of variables -- and a data base that is
    /// not one is refused at its line (brief recipekinds, item 1: a Makefile
    /// driven by variables). Its inputs: equivalence partitioning over each
    /// origin and each operator, and one malformed line of each kind; what
    /// decides: gNU make 4.4.1's `print_variable_data_base` and its manual (6.7
    /// "The override Directive", 9.5 "Overriding Variables").
    ///
    /// Verifies: 0300, D-20261224-0025. Technique: syntax. Oracle:
    /// specification.
    #[test]
    fn make_s_data_base_is_read_for_the_command_line_s_variables() {
        let read = |text: &str| -> BTreeMap<String, String> {
            Format::MakeDatabase.read(text).expect("a record").entries
        };
        let pairs = |list: &[(&str, &str)]| -> BTreeMap<String, String> {
            list.iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect()
        };
        // GNU make's data base, as make 4.4.1 prints it: the command line's
        // variables, an override's said so, everything else not an entry.
        let database = "# GNU Make 4.4.1\nmake: Entering directory '/source/lib'\n\n# Variables\n\n\
                        # environment\nPATH = /usr/bin\n# default\nMAKE_VERSION := 4.4.1\n\
                        # 'override' directive (from 'Makefile', line 4)\nLIB := lib64\n\
                        # makefile (from 'Makefile', line 6)\ndefine MULTI\nline1\n# command \
                        line\nendef\n# command line\nPREFIX = /usr\n# command line\nEMPTY = \n\
                        # command line\nBARE =\n# command line\nSIMPLE := a = b\n# automatic\n\
                        @D = $(patsubst %/,%,$(dir $@))\n# variable set hash-table stats:\n# Load=1\n\
                        \n# Pattern-specific Variable Values\n# command line\nAFTER = x\n";
        assert_eq!(
            read(database),
            pairs(&[
                ("BARE", ""),
                ("EMPTY", ""),
                ("LIB", "lib64, set by an override directive of the Makefile"),
                ("PREFIX", "/usr"),
                ("SIMPLE", "a = b"),
            ])
        );
        for (text, line, says) in [
            ("make: *** No targets.  Stop.\n", 1, "printed no data base"),
            ("# Variables\n\n# command line\nA = 1\n", 4, "does not end"),
            (
                "# Variables\nA = 1\n# variable set hash-table stats:\n",
                2,
                "without the comment",
            ),
            (
                "# Variables\n# command line\nA\n# variable set hash-table stats:\n",
                3,
                "an operator",
            ),
            (
                "# Variables\n# command line\nA ?= 1\n# variable set hash-table stats:\n",
                3,
                "an operator",
            ),
            (
                "# Variables\n# command line\nA =1\n# variable set hash-table stats:\n",
                3,
                "an operator",
            ),
            (
                "# Variables\n# makefile\ndefine A\nx\n# variable set hash-table stats:\n",
                3,
                "without its endef",
            ),
            (
                "# Variables\n# command line\nA = 1\n# command line\nA = 2\n# variable set \
                 hash-table stats:\n",
                5,
                "twice",
            ),
        ] {
            let refused = Format::MakeDatabase.read(text).expect_err(text);
            assert_eq!(
                refused.line,
                line,
                "{text:?}: {}",
                atomos_error::said(&refused)
            );
            let said = atomos_error::said(&refused);
            assert!(said.contains(says), "{text:?}: {said}");
        }
    }

    /// Requirement: Go's record is read whole, as `go version -m` prints it
    /// (brief k3srecipe, item 2). Technique: equivalence partitioning --
    /// two programs built alike, with each form of line and setting Go
    /// writes. Oracle: Go's `runtime/debug.BuildInfo.String` and
    /// `strconv.Quote`, whose output the record is.
    #[test]
    fn go_s_record_is_read_whole() {
        let read = |format: Format, text: &str| -> BTreeMap<String, String> {
            format.read(text).expect("a record").entries
        };
        let pairs = |list: &[(&str, &str)]| -> BTreeMap<String, String> {
            list.iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect()
        };
        // Go's record of two programs built alike: its Go, every setting by
        // its key, each tag and each string the link sets apart -- the last
        // of a name set twice, as Go's linker takes it -- a key and a value
        // quoted as Go quotes a string; each module as the build took it,
        // the replacement's version where one replaces it, none where a
        // directory does, and the empty line Go ends a replaced module with
        // no entry. The second program links a module the first does not.
        let program = |file: &str, path: &str| {
            format!(
                "{file}: go1.26.12\n\tpath\t{path}\n\tmod\tex.com/m\t(devel)\t\n\
                 \tdep\tex.com/d\tv1.0.0\th1:AA=\n\tdep\tex.com/r\tv1.0.0\n\
                 \t=>\tex.com/s\tv1.1.0\th1:BB=\n\t\n\tbuild\t-buildmode=pie\n\
                 \tbuild\t-ldflags=\"-X a.B=1 -X=a.C=2 --X a.B=3 '-X' a.D=4 -s\"\n\
                 \tbuild\t-tags=x,y\n\tbuild\tCGO_ENABLED=1\n\
                 \tbuild\tCGO_CFLAGS=\"-O2 -DA=\\\"b\\\" \\x41\\u00e9\\n\"\n\
                 \tbuild\t\"a=b\"=c\n\tbuild\tGOAMD64=v3\n\
                 \tbuild\tE=\"\\a\\b\\f\\r\\t\\v\\\\\\U0001F600\"\n"
            )
        };
        let two = program("bin/a", "ex.com/m/a")
            + &program("bin/b", "ex.com/m/b")
                .replace("\tpath\tex.com/m/b\n", "\tpath\tex.com/m/b\n\tdep\tex.com/l\tv0.1.0\n\t=>\t../l\t\t\n\t\n\tdep\tex.com/e\tv2.0.0\th1:CC=\n");
        assert_eq!(
            read(Format::Go, &two),
            pairs(&[
                ("-X a.B", "3"),
                ("-X a.C", "2"),
                ("-X a.D", "4"),
                ("-buildmode", "pie"),
                ("-ldflags", "-X a.B=1 -X=a.C=2 --X a.B=3 '-X' a.D=4 -s"),
                ("CGO_CFLAGS", "-O2 -DA=\"b\" A\u{e9}\n"),
                ("CGO_ENABLED", "1"),
                ("E", "\u{7}\u{8}\u{c}\r\t\u{b}\\\u{1f600}"),
                ("GOAMD64", "v3"),
                ("a=b", "c"),
                ("go", "go1.26.12"),
                ("module ex.com/d", "v1.0.0"),
                ("module ex.com/e", "v2.0.0"),
                ("module ex.com/r", "v1.1.0"),
                ("replacement ex.com/l", "../l"),
                ("replacement ex.com/r", "ex.com/s"),
                ("tag x", "enabled"),
                ("tag y", "enabled"),
            ])
        );
    }

    /// Requirement: a record that is not one of its format is refused at
    /// the line where it stops being one (brief recipeeffective, item 2).
    /// Technique: equivalence partitioning -- one malformed line of each
    /// kind a format can hold. Oracle: each format's own definition, as
    /// above.
    #[test]
    fn a_record_is_refused_at_the_line_that_is_not_its_format_s() {
        for (format, text, line, says) in [
            (Format::Kconfig, "CONFIG_A=y\nA=y\n", 2, "neither"),
            (Format::Kconfig, "CONFIG_A=\n", 1, "neither"),
            (
                Format::Kconfig,
                "# CONFIG_A-B is not set\n",
                1,
                "names no symbol",
            ),
            (Format::Kconfig, "CONFIG_A=y\nCONFIG_A=m\n", 2, "twice"),
            (
                Format::Kconfig,
                "CONFIG_A=y\n# CONFIG_A is not set\n",
                2,
                "twice",
            ),
            (
                Format::Kconfig,
                "# CONFIG_A is not set\nCONFIG_A=y\n",
                2,
                "twice",
            ),
            (Format::Meson, "{\"name\":\"a\"}", 1, "not an array"),
            (
                Format::Meson,
                "[{\"name\":\"\",\"type\":\"boolean\",\"value\":true}]",
                1,
                "name is empty",
            ),
            (
                Format::Meson,
                "[{\"name\":\"a\",\"type\":\"x\",\"value\":null}]",
                1,
                "none of",
            ),
            (
                Format::Meson,
                "[{\"name\":\"a\",\"type\":\"x\",\"value\":{}}]",
                1,
                "none of",
            ),
            (
                Format::Meson,
                "[{\"name\":\"a\",\"type\":\"x\",\"value\":[1]}]",
                1,
                "no string",
            ),
            (
                Format::Meson,
                "[{\"name\":\"a\",\"type\":\"x\",\"value\":1},{\"name\":\"a\",\"type\":\"x\",\"value\":2}]",
                1,
                "twice",
            ),
        ] {
            let refused = format.read(text).expect_err(text);
            assert_eq!(
                (refused.line, refused.format),
                (line, format),
                "{text:?}: {}",
                atomos_error::said(&refused)
            );
            let said = atomos_error::said(&refused);
            assert!(said.contains(says), "{text:?}: {said}");
        }
    }

    /// GNU autoconf's `config.log` is read for its output variables -- an
    /// automake conditional among them -- the answers it logged for its
    /// checks, the last of a check made twice, and its definitions, a
    /// function-like macro among them (brief recipekinds, item 1: "a setting
    /// recorded only as an output variable or by libtool").
    ///
    /// Verifies: 0300, D-20261224-0025. Technique: syntax. Oracle:
    /// specification.
    #[test]
    fn an_autoconf_log_is_read_for_its_variables_answers_and_definitions() {
        let read = |format: Format, text: &str| -> BTreeMap<String, String> {
            format.read(text).expect("a record").entries
        };
        let pairs = |list: &[(&str, &str)]| -> BTreeMap<String, String> {
            list.iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect()
        };
        let log = "configure:10: checking whether to build static libraries\nconfigure:11: result: \
                   yes\nconfigure:12: checking for a\ngcc -c conftest.c\nconfigure:13: $? = 0\n\
                   configure:14: result: none needed\nconfigure:20: checking whether to build static \
                   libraries\nconfigure:21: result: no\nconfigure:22: result: an answer of nothing \
                   asked\nconfigurex: checking z\nconfigure:: checking y\n\
                   configure: a test said ## Output variables. ## in passing\n\
                   ## ----------------- ##\n## Output variables. ##\n## ----------------- ##\n\n\
                   \n\n# the parts of a value of several lines, sorted apart\n'\n\
                   A_TRUE=''\nA_FALSE='#'\nB_TRUE='#'\nCFLAGS='-O2'\nBARE=x\nQUOTED='it'\\''s'\n\
                   LINES='one\nODD='x'y\ntwo'\n\n## ------------------- ##\n## File substitutions. ##\n\
                   ## ------------------- ##\n\nF=''\n\n## ----------- ##\n## confdefs.h. ##\n\
                   ## ----------- ##\n\n/* confdefs.h */\n#define PACKAGE \"x\"\n#define HAVE_X 1\n\
                   #define EMPTY\n#define alignas(n) _Alignas(n)\n#define F(a,...) x\n\
                   #define G() y\n\nconfigure: exit 0\n";
        assert_eq!(
            read(Format::Autoconf, log),
            pairs(&[
                ("checked for a", "none needed"),
                ("checked whether to build static libraries", "no"),
                ("conditional A", "true"),
                ("conditional B", "false"),
                ("define EMPTY", ""),
                ("define F(a,...)", "x"),
                ("define G()", "y"),
                ("define HAVE_X", "1"),
                ("define alignas(n)", "_Alignas(n)"),
                ("define PACKAGE", "\"x\""),
                ("output A_FALSE", "#"),
                ("output A_TRUE", ""),
                ("output B_TRUE", "#"),
                ("output CFLAGS", "-O2"),
                ("output QUOTED", "it's"),
            ])
        );
    }

    /// Thomas Dickey's autoconf's `config.log` is read for its definitions -- a
    /// function-like macro, a value that is no number, one made twice -- and
    /// the answers it logged, under its own titles; and an autoconf log of two
    /// runs of configure (`AX_ENABLE_BUILDDIR`'s), or a Dickey log without its
    /// `confdefs.h`, is refused at its line (brief recipekinds, item 1:
    /// "ncurses Dickey autoconf", "libffi's builddir reconfigure").
    ///
    /// Verifies: 0300, D-20261224-0025. Technique: syntax. Oracle:
    /// specification.
    #[test]
    fn a_dickey_log_is_read_and_a_log_of_two_runs_refused() {
        let log = "configure:229: checking if you want to build with Ada\nconfigure:230: \
                   result: no\n## ---------------- ##\n## Cache variables.  ##\n\
                   ## ---------------- ##\n\nac_cv_c_compiler_gnu=yes\n\n## ------------ ##\n\
                   ## confdefs.h.  ##\n## ------------ ##\n\n#define NEED_WCHAR_H 1\n\
                   #define NEED_WCHAR_H 1\n#define GCC_PRINTFLIKE(fmt,var) x\n\
                   #define USE_OPENPTY_HEADER <pty.h>\n\nconfigure: exit 0\n";
        let read: BTreeMap<String, String> = Format::Dickey.read(log).expect("a record").entries;
        let expected: BTreeMap<String, String> = [
            ("checked if you want to build with Ada", "no"),
            ("define GCC_PRINTFLIKE(fmt,var)", "x"),
            ("define NEED_WCHAR_H", "1"),
            ("define USE_OPENPTY_HEADER", "<pty.h>"),
        ]
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
        assert_eq!(read, expected);
        for (format, text, line, says) in [
            // Dickey's log without its confdefs.h, or GNU's title for it.
            (Format::Dickey, "configure: exit 1\n", 1, "did not end"),
            (
                Format::Dickey,
                "## - ##\n## confdefs.h. ##\n## - ##\n#define A 1\n",
                4,
                "did not end",
            ),
            (
                Format::Dickey,
                "## - ##\n## confdefs.h.  ##\n## - ##\n#if A\n",
                4,
                "#define NAME",
            ),
            (
                Format::Autoconf,
                "## - ##\n## Output variables. ##\n## - ##\n\n## - ##\n## confdefs.h. ##\n\
                 ## - ##\n#define F(a b) x\n",
                8,
                "function-like macro",
            ),
            (
                Format::Autoconf,
                "## - ##\n## Output variables. ##\n## - ##\n\n## - ##\n## confdefs.h. ##\n\
                 ## - ##\n#define F(1) x\n",
                8,
                "function-like macro",
            ),
            // Two runs of configure in one log: the second's section, at its
            // title, refused.
            (
                Format::Autoconf,
                "## - ##\n## Output variables. ##\n## - ##\nA_TRUE='#'\n## - ##\n\
                 ## Output variables. ##\n## - ##\nA_TRUE=''\n",
                6,
                "configured in place (builddir)",
            ),
        ] {
            let refused = format.read(text).expect_err(text);
            assert_eq!((refused.line, refused.format), (line, format), "{text:?}");
            let said = atomos_error::said(&refused);
            assert!(said.contains(says), "{text:?}: {said}");
        }
    }

    /// Requirement: as above, for the records of autotools, OpenSSL,
    /// `CMake` and cargo. Technique: equivalence partitioning. Oracle: each
    /// format's own definition.
    #[test]
    fn a_build_tool_s_record_is_refused_at_the_line_that_is_not_its_format_s() {
        for (format, text, line, says) in [
            (Format::Autoconf, "configure: exit 1\n", 1, "did not end"),
            (
                Format::Autoconf,
                "## Output variables. ##\n--\nA_TRUE=''\n",
                3,
                "did not end",
            ),
            (
                Format::Autoconf,
                "## - ##\n## Output variables. ##\n## - ##\nA_TRUE='y'\n",
                4,
                "empty or #",
            ),
            (
                Format::Autoconf,
                "## - ##\n## Output variables. ##\n## - ##\nA_TRUE=''\nA_TRUE='#'\n",
                5,
                "twice",
            ),
            (
                Format::Autoconf,
                "## - ##\n## Output variables. ##\n## - ##\n\n## - ##\n## confdefs.h. ##\n\
                 ## - ##\n#if X\n",
                8,
                "#define NAME",
            ),
            (Format::Openssl, "    asm\n", 1, "before Enabled"),
            (
                Format::Openssl,
                "Enabled features:\n    asm\n",
                2,
                "not whole",
            ),
            (
                Format::Openssl,
                "Enabled features:\n    asm [x]\nDisabled features:\n",
                2,
                "four spaces",
            ),
            (
                Format::Openssl,
                "Enabled features:\nDisabled features:\n    aria\n",
                3,
                "four spaces",
            ),
            (
                Format::Openssl,
                "Enabled features:\nDisabled features:\nEnabled features:\n",
                3,
                "four spaces",
            ),
            (
                Format::Openssl,
                "Enabled features:\n    a\n    a\nDisabled features:\n",
                3,
                "twice",
            ),
            (Format::Cmake, "A=ON\n", 1, "KEY:TYPE=VALUE"),
            (Format::Cmake, "A:bool=ON\n", 1, "KEY:TYPE=VALUE"),
            (Format::Cmake, ":BOOL=ON\n", 1, "KEY:TYPE=VALUE"),
            (Format::Cmake, "\"A:BOOL=ON\n", 1, "quoted key"),
            (Format::Cmake, "A:BOOL=ON\nA:BOOL=OFF\n", 2, "twice"),
            (Format::Cargo, "", 1, "no root"),
            (Format::Cargo, "a 1.0\tgz\n", 1, "no crate"),
            (Format::Cargo, "a v1.0.0\tgz,gz\n", 1, "twice"),
        ] {
            let refused = format.read(text).expect_err(text);
            assert_eq!(
                (refused.line, refused.format),
                (line, format),
                "{text:?}: {}",
                atomos_error::said(&refused)
            );
            let said = atomos_error::said(&refused);
            assert!(said.contains(says), "{text:?}: {said}");
        }
        assert_eq!(
            Format::Kconfig
                .read("A=y\n")
                .map_err(|unread| unread.to_string()),
            Err(
                "the kernel's .config, line 1: neither CONFIG_X=value, # CONFIG_X is not set, a \
                 comment nor empty"
                    .to_owned()
            )
        );
    }

    /// Requirement: as above, for the modules of Go's record: a module is
    /// linked at a version and replaced right after it alone, and the
    /// programs of one build link one version of it, replaced by one
    /// module (k3srecipe review, finding 2). Technique: equivalence
    /// partitioning and error guessing. Oracle: Go's
    /// `runtime/debug.BuildInfo.String`, and minimal version selection's
    /// one version of each module in a build list.
    #[test]
    fn go_s_record_links_one_version_of_each_module() {
        for (text, line, says) in [
            ("a: go1.26\n\tdep\tm\n", 2, "path, mod, dep"),
            (
                "a: go1.26\n\tpath\tp\n\t=>\ta\tv1\n",
                3,
                "after no module it replaces",
            ),
            (
                "a: go1.26\n\tdep\tm\tv0\n\t=>\ta\tv1\n\t\n\t=>\tb\tv2\n",
                5,
                "after no module it replaces",
            ),
            (
                "a: go1.26\n\tdep\tm\tv1\nb: go1.26\n\tdep\tm\tv2\n",
                4,
                "two programs link otherwise",
            ),
            (
                "a: go1.26\n\tdep\tm\tv1\n\t=>\tn\tv1\n\t\nb: go1.26\n\tdep\tm\tv1\n\t=>\to\tv1\n",
                7,
                "two programs link otherwise",
            ),
        ] {
            let refused = Format::Go.read(text).expect_err(text);
            let said = atomos_error::said(&refused);
            assert_eq!(refused.line, line, "{text:?}: {said}");
            assert!(said.contains(says), "{text:?}: {said}");
        }
    }

    /// Requirement: as above, for Go's record: a line that is none of Go's,
    /// a setting or a tag said twice, a quote not closed and a program
    /// built otherwise than the first are refused at their line (brief
    /// k3srecipe, item 2). Technique: equivalence partitioning and error
    /// guessing. Oracle: Go's `runtime/debug.BuildInfo.String` and
    /// `strconv.Quote`.
    #[test]
    fn go_s_record_is_refused_at_the_line_that_is_not_its_format_s() {
        for (format, text, line, says) in [
            (Format::Go, "", 1, "no program"),
            (Format::Go, "bin/a go1.26\n", 1, "<file>: <its Go>"),
            (Format::Go, "bin/a: 1.26\n", 1, "<file>: <its Go>"),
            (Format::Go, ": go1.26\n", 1, "<file>: <its Go>"),
            (Format::Go, "\tpath\ta\n", 1, "before its program"),
            (Format::Go, "a: go1.26\n\tpath\n", 2, "path, mod, dep"),
            (Format::Go, "a: go1.26\n\tbuilt\ta=b\n", 2, "path, mod, dep"),
            (
                Format::Go,
                "a: go1.26\n\tpath\ta\n\t\n",
                3,
                "path, mod, dep",
            ),
            (
                Format::Go,
                "a: go1.26\n\tdep\tm\tv0\n\t=>\ta\tv1\n\t\tb\n",
                4,
                "path, mod, dep",
            ),
            (
                Format::Go,
                "a: go1.26\n\tdep\tm\tv0\n\t=>\ta\tv1\nb: go1.26\n\t\n",
                5,
                "path, mod, dep",
            ),
            (Format::Go, "a: go1.26\n\tbuild\tab\n", 2, "KEY=VALUE"),
            (Format::Go, "a: go1.26\n\tbuild\t=b\n", 2, "KEY=VALUE"),
            (Format::Go, "a: go1.26\n\tbuild\t\"a=b\n", 2, "KEY=VALUE"),
            (Format::Go, "a: go1.26\n\tbuild\t\"a\"b=c\n", 2, "KEY=VALUE"),
            (Format::Go, "a: go1.26\n\tbuild\ta=\"b\"c\n", 2, "KEY=VALUE"),
            (
                Format::Go,
                "a: go1.26\n\tbuild\ta=\"\\q\"\n",
                2,
                "KEY=VALUE",
            ),
            (
                Format::Go,
                "a: go1.26\n\tbuild\ta=\"\\x4\"\n",
                2,
                "KEY=VALUE",
            ),
            (
                Format::Go,
                "a: go1.26\n\tbuild\ta=\"\\x80\"\n",
                2,
                "KEY=VALUE",
            ),
            (
                Format::Go,
                "a: go1.26\n\tbuild\ta=\"\\ud800\"\n",
                2,
                "KEY=VALUE",
            ),
            (
                Format::Go,
                "a: go1.26\n\tbuild\ta=1\n\tbuild\ta=2\n",
                3,
                "twice",
            ),
            (Format::Go, "a: go1.26\n\tbuild\t-tags=x,x\n", 2, "twice"),
            (
                Format::Go,
                "a: go1.26\n\tbuild\t-ldflags=\"-X 'a=b\"\n",
                2,
                "not closed",
            ),
            (
                Format::Go,
                "a: go1.26\n\tbuild\ta=1\nb: go1.26\n\tbuild\ta=2\n",
                3,
                "built otherwise",
            ),
            (Format::Go, "a: go1.26\nb: go1.27\n", 2, "built otherwise"),
        ] {
            let refused = format.read(text).expect_err(text);
            assert_eq!(
                (refused.line, refused.format),
                (line, format),
                "{text:?}: {}",
                atomos_error::said(&refused)
            );
            let said = atomos_error::said(&refused);
            assert!(said.contains(says), "{text:?}: {said}");
        }
    }

    /// Requirement: a switch the build took otherwise is refused where its
    /// record shows it only to a careful reader -- a definition made `0`
    /// where the switch enables, a `CMake` option `cmake_dependent_option`
    /// hid because its dependency is unmet -- and a section's title inside
    /// a value of several lines ends no section (review of
    /// recipeeffective, B2, S2, N3). Technique: error guessing. Oracle:
    /// autoconf's `AC_DEFINE` (`1` where no value is given) and
    /// `CMakeDependentOption.cmake` (an `INTERNAL` entry, the forced value
    /// a normal variable).
    #[test]
    fn a_switch_taken_otherwise_is_refused_where_the_record_hides_it() {
        let reason = "      verified_in: [a:1]\n      reason: {row: M24.2}\n";
        let autotools = build(&format!(
            "autotools:\n  switches:\n    - enable: x\n{reason}      define: HAVE_X\n"
        ));
        let log = |definition: &str| {
            format!(
                "## ----------------- ##\n## Output variables. ##\n## ----------------- ##\n\n\
                 ## a part of a value, sorted first ##\nA_TRUE=''\n\n## ----------- ##\n\
                 ## confdefs.h. ##\n## ----------- ##\n\n{definition}\nconfigure: exit 0\n"
            )
        };
        assert_eq!(
            Format::Autoconf
                .read(&log("#define HAVE_X 1"))
                .expect("a record")
                .entries
                .get("conditional A")
                .map(String::as_str),
            Some("true")
        );
        held(
            &autotools,
            &Requested::all(&autotools, &LAYOUT),
            &log("#define HAVE_X 1"),
        )
        .expect("taken as asked");
        let Err(Refused::Differs(differ)) = held(
            &autotools,
            &Requested::all(&autotools, &LAYOUT),
            &log("#define HAVE_X 0"),
        ) else {
            panic!("a definition made 0 is refused");
        };
        assert_eq!(
            differ[0].to_string(),
            "--enable-x: requested 1, effective 0"
        );
        let Err(Refused::Differs(differ)) = held(
            &autotools,
            &Requested::all(&autotools, &LAYOUT),
            &log("#define HAVE_X"),
        ) else {
            panic!("a definition made empty is refused");
        };
        assert_eq!(
            differ[0].to_string(),
            "--enable-x: requested 1, effective defined as nothing"
        );
        let cmake = switched("cmake", &[("enable", "DEPENDENT")], "");
        // The build type the plan passes and holds, as a language declares
        // it.
        let release = "CMAKE_BUILD_TYPE:STRING=Release\n";
        held(
            &cmake,
            &Requested::all(&cmake, &LAYOUT),
            &format!("{release}DEPENDENT:BOOL=ON\n"),
        )
        .expect("taken as asked");
        let Err(Refused::Differs(differ)) = held(
            &cmake,
            &Requested::all(&cmake, &LAYOUT),
            &format!("{release}DEPENDENT:INTERNAL=ON\n"),
        ) else {
            panic!("a hidden option is refused");
        };
        assert_eq!(
            differ[0].to_string(),
            "-DDEPENDENT=ON: requested ON, effective ON, an entry of type INTERNAL, hidden from \
             the user"
        );
    }

    /// Requirement: the summary `configure` logs last is read, each line
    /// `<label>: <value>` an entry `yes` or `no`, so that a switch its
    /// package records in no conditional or definition is held too (the
    /// coordinator, 2026-12-24: a switch the build ignored fails).
    /// Technique: equivalence partitioning -- a value empty, `no`, `yes`, a
    /// path; a line without a colon; an empty result of an earlier check;
    /// a label said twice; no summary. Oracle: util-linux's summary in its
    /// `config.log` (`configure:<n>: result:`, then its indented lines).
    #[test]
    fn configure_s_summary_is_read_as_yes_or_no() {
        let trap = "## ----------------- ##\n## Output variables. ##\n## ----------------- ##\n\n\
                    A_TRUE=''\n";
        let log = |summary: &str| {
            format!(
                "configure:1: checking for suffix of executables\nconfigure:2: result: \n\
                 configure:3: result:\n        x  1.0\n\n        Python:       \n        \
                 Systemd support:   no\n        compiler:   clang / clang++\n        Coverage \
                 enabled   no\n{summary}config.status:1: creating Makefile\n{trap}"
            )
        };
        let read = Format::Autoconf.read(&log("")).expect("a record").entries;
        let summary: Vec<(&str, &str)> = read
            .iter()
            .filter(|(key, _)| key.starts_with("summary "))
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        assert_eq!(
            summary,
            [
                ("summary Python", "no"),
                ("summary Systemd support", "no"),
                ("summary compiler", "yes"),
            ]
        );
        let refused = Format::Autoconf
            .read(&log("        Python:   /usr/bin/python3\n"))
            .expect_err("a label twice");
        assert_eq!(refused.line, 10, "{}", atomos_error::said(&refused));
        assert!(atomos_error::said(&refused).contains("said twice"));
        let none = Format::Autoconf
            .read(trap)
            .expect("a record without a summary");
        assert!(none.entries.keys().all(|key| !key.starts_with("summary ")));
        let python = build(
            "autotools:\n  switches:\n    - without: python\n      verified_in: [a:1]\n      \
             reason: {row: M24.2}\n      summary: Python\n",
        );
        held(&python, &Requested::all(&python, &LAYOUT), &log("")).expect("taken as asked");
        let Err(Refused::Differs(differ)) = held(&python, &Requested::all(&python, &LAYOUT), trap)
        else {
            panic!("a summary line absent is refused");
        };
        assert_eq!(
            differ[0].to_string(),
            "--without-python: requested no, effective absent from autoconf's config.log"
        );
    }

    /// Requirement: the effective switches are kept as what the record
    /// holds of the values the build took, the same for the same values
    /// whatever else the record held -- a `config.log`'s host and date, the
    /// output variables and answers no switch is held to -- so that one
    /// build's output is another's (review of recipeeffective, S4). Technique: two records differing only in what is not read.
    /// Oracle: the entries, a line each, in the keys' order.
    #[test]
    fn the_effective_switches_are_kept_without_the_record_s_host() {
        let log = |host: &str| {
            format!(
                "## --------- ##\n## Platform. ##\n## --------- ##\n\nhostname = {host}\n\
                 date = {host}\n\n## ----------------- ##\n## Output variables. ##\n\
                 ## ----------------- ##\n\nB_TRUE='#'\nA_TRUE=''\n\n## ----------- ##\n\
                 ## confdefs.h. ##\n## ----------- ##\n\n#define HAVE_X 1\nconfigure: exit 0\n"
            )
        };
        let kept = |host: &str| {
            Format::Autoconf
                .read(&log(host))
                .expect("a record")
                .to_string()
        };
        assert_eq!(kept("one"), kept("other"));
        // The output variables are read too, an output variable being what
        // a switch of glibc's is held to.
        assert_eq!(
            kept("one"),
            "conditional A\ttrue\nconditional B\tfalse\ndefine HAVE_X\t1\noutput A_TRUE\t\noutput \
             B_TRUE\t#\n"
        );
        // Held, a build keeps of the output variables and the answers only
        // those a switch is held to: a limit measured is the host's.
        let static_off = switched(
            "autotools",
            &[("disable", "static")],
            "      checked: whether to build static libraries\n      records: \"no\"\n",
        );
        let answered = log("one").replace(
            "## --------- ##\n## Platform.",
            "configure:1: checking whether to build static libraries\nconfigure:2: result: no\n\
             configure:3: checking the maximum length of command line arguments\n\
             configure:4: result: 1572864\n## --------- ##\n## Platform.",
        );
        assert_eq!(
            held(
                &static_off,
                &Requested::all(&static_off, &LAYOUT),
                &answered
            )
            .expect("taken")
            .to_string(),
            "checked whether to build static libraries\tno\nconditional A\ttrue\n\
             conditional B\tfalse\ndefine HAVE_X\t1\n"
        );
    }

    /// Requirement: a record that is not one refuses the build as such,
    /// before any switch is held to it; the format of each kind is its
    /// build system's (brief recipeeffective, item 2). Technique: example.
    /// Oracle: the table of the module.
    #[test]
    fn a_record_that_is_not_one_is_refused_and_each_kind_has_its_format() {
        let meson = switched("meson", &[("enable", "a")], "");
        assert!(matches!(
            held(&meson, &Requested::all(&meson, &LAYOUT), "{}"),
            Err(Refused::Unread(_))
        ));
        assert_eq!(
            Refused::Unread(Format::Meson.read("{}").expect_err("no array")).to_string(),
            "the build's record of its switches cannot be read"
        );
        let shown: Vec<String> = [
            Format::Kconfig,
            Format::Meson,
            Format::Autoconf,
            Format::Openssl,
            Format::Cmake,
            Format::Cargo,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            shown,
            [
                "the kernel's .config",
                "meson's intro-buildoptions.json",
                "autoconf's config.log",
                "OpenSSL's configdata.pm --options",
                "CMake's CMakeCache.txt",
                "cargo tree's features",
            ]
        );
        assert_eq!(Format::of(&switched("cmake", &[], "")), Some(Format::Cmake));
        // A switch absent from a record whose absence is not a value of its
        // own is said absent from it.
        let differ = differences(
            Format::Cmake,
            &[Requested {
                switch: "-DA=ON".to_owned(),
                key: "A".to_owned(),
                value: Some("ON".to_owned()),
            }],
            &entries(&[]),
        );
        assert_eq!(differ[0].effective, "absent from CMake's CMakeCache.txt");
        assert_eq!(
            differences(
                Format::Autoconf,
                &[Requested {
                    switch: "--with-a".to_owned(),
                    key: "define HAVE_A".to_owned(),
                    value: Some("defined".to_owned()),
                }],
                &entries(&[]),
            )[0]
            .effective,
            "not defined"
        );
    }
}
