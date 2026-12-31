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
//! | `makefile` | GNU make's data base, as `make --print-data-base` prints it with the switches given; with the line's flags given by its own variables, printed again without the link variable's value ([`Format::MakeOwn`]) | its variable, given on the command line with its value -- not overridden by the Makefile; the link variable's own value, of origin `makefile`, the value the recipe keeps |
//! | `cmake` | `CMakeCache.txt`, configured with `-DCMAKE_BUILD_TYPE=Release`, held | its cache entry's value, of a type the project declared: not `UNINITIALIZED` (given, never declared), and not `INTERNAL` or `STATIC`, which hide it from the user -- `cmake_dependent_option` keeps a value given there while its dependency is unmet and builds with its forced one; a `variable`, which the project reads and declares no entry for, its `UNINITIALIZED` entry as given |
//! | `cargo` | what `cargo tree --prefix none --format '{p}\t{f}'` prints | the root's features |
//! | `configure` (FFmpeg's design) | its headers and make fragments, as `tail -v -n +1` prints them | the definition `CONFIG_N` its header writes for the switch's option, `1` or `0`, or the definition or make variable it names with its value; with a component list, `disable: everything` the set of every component built, as its header of components (`config_components.h`) says it in `CONFIG_<NAME>_<CLASS>` |
//! | `go` | what `go version -m` prints of each program built: Go's own record of its build, which the go command embeds in it | `CGO_ENABLED`, a build tag, a string its link sets (`-X`), and the module whose version or replacement such a string is |
//! | `gn` | what `gn args <dir> --list --json` prints: every argument the build files declare, with the value the build takes | its argument's value as GN writes it (`true`, `2`, `"wayland"`), and each argument the official configuration implies as its recipe says it ([`crate::system::Implied`]) |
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
use super::profile::{CMAKE_RELEASE, GN_PLANNED, GN_RELEASE, MESON_RELEASE};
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
    /// GNU make's data base as [`Self::MakeDatabase`], printed without the
    /// value the plan gives a Makefile's link variable ([`MakeFlags`]):
    /// each variable the Makefile itself sets, with its value as the
    /// Makefile writes it -- what the plan keeps of the link variable's
    /// own value is held to it.
    ///
    /// [`MakeFlags`]: crate::system::MakeFlags
    MakeOwn,
    /// `CMake`'s `CMakeCache.txt`: every cache entry, its type and value.
    Cmake,
    /// What `cargo tree --prefix none --format '{p}\t{f}'` prints: every
    /// crate the build compiles with its features, the root first.
    Cargo,
    /// What `go version -m` prints of each program a Go build made: the
    /// record the go command embeds in every program it links -- its Go,
    /// its modules, and every setting it was built with.
    Go,
    /// What `gn args <dir> --list --json` prints: an array of every
    /// argument the build files declare, each with its default and, where
    /// it is given, its current value, as GN's own text of it.
    Gn,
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
            Build::Gn(_) => Some(Self::Gn),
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
            Self::MakeOwn => "the Makefile's own values of GNU make's data base",
            Self::Cmake => "CMake's CMakeCache.txt",
            Self::Cargo => "cargo tree's features",
            Self::Go => "Go's build information",
            Self::Gn => "gn args --list --json",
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
            Self::MakeDatabase => make_database(text, refused, Origin::CommandLine)?,
            Self::MakeOwn => make_database(text, refused, Origin::Makefile)?,
            Self::Cmake => cmake(text, refused)?,
            Self::Cargo => cargo(text, refused)?,
            Self::Go => go(text, refused)?,
            Self::Gn => gn(text, refused)?,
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

/// An argument's value in GN's record: GN's own text of it.
#[derive(serde::Deserialize)]
struct GnSetting {
    value: String,
}

/// One argument of what `gn args --list --json` prints: its name, its
/// default and, where it is given, its current value; GN's other fields
/// (where each is said, its comment) are not what a switch is held to.
#[derive(serde::Deserialize)]
struct GnArgument {
    name: String,
    #[serde(default)]
    current: Option<GnSetting>,
    #[serde(rename = "default")]
    declared: Option<GnSetting>,
}

/// What `gn args <dir> --list --json` prints: an array of the arguments
/// every build file of the build declares, each keyed by its name with the
/// value the build takes -- the current one where the build is given it,
/// else its default -- as GN writes it: `true`, `2`, `"wayland"` with its
/// quotes, a list in brackets.
fn gn(
    text: &str,
    refused: impl Fn(usize, &str) -> Unread,
) -> Result<BTreeMap<String, String>, Unread> {
    let arguments: Vec<GnArgument> = atomos_json::from_str(text).map_err(|error| {
        refused(
            error.line().max(1),
            "not an array of arguments, each with its name and default",
        )
    })?;
    let mut entries = BTreeMap::new();
    for argument in arguments {
        if !identifier(&argument.name) {
            return Err(refused(
                1,
                &format!("argument {:?}: no identifier", argument.name),
            ));
        }
        let named = |what: &str| refused(1, &format!("argument {:?}: {what}", argument.name));
        let Some(setting) = argument.current.or(argument.declared) else {
            return Err(named("neither a current value nor a default"));
        };
        let twice = named("said twice");
        insert(&mut entries, argument.name, setting.value, || twice)?;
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// `# command line`.
    CommandLine,
    /// `# 'override' directive (from '<file>', line <n>)`.
    Override,
    /// `# makefile (from '<file>', line <n>)`: the Makefile's own.
    Makefile,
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
/// switch gave, and none. Read for the Makefile's own values (`read` the
/// Makefile's origin), each variable the Makefile sets is the entry, with
/// its value as written, and none other. What make prints around the data
/// base (its version, the date, `Entering directory`) is not read.
fn make_database(
    text: &str,
    refused: impl Fn(usize, &str) -> Unread,
    read: Origin,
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
                _ if comment.starts_with("makefile (from ") => Origin::Makefile,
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
        let value = match (read, from) {
            (Origin::CommandLine, Origin::CommandLine) | (Origin::Makefile, Origin::Makefile) => {
                value.to_owned()
            }
            (Origin::CommandLine, Origin::Override) => {
                format!("{value}, set by an override directive of the Makefile")
            }
            _ => continue,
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
    /// GN's arguments.
    Gn,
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
        // As GN writes the value: an integer bare, a string in its quotes.
        (Named::Gn, Toggle::Set(_, value)) => Some(crate::system::gn_literal(value.as_str())),
        (Named::Gn, _) => Some(chosen(toggle, "true", "false")),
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
            Build::Gn(gn) => (GN_PLANNED.iter())
                .filter_map(|argument| {
                    let (key, value) = argument.split_once('=')?;
                    Some(passed(argument, key, value))
                })
                .chain(gn.implied().iter().map(|implied| Self {
                    switch: format!("{GN_RELEASE} implies {}", implied.argument),
                    key: implied.argument.to_string(),
                    value: Some(implied.value.to_string()),
                }))
                .collect(),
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
        // GN's record is every argument the build files declare, many of
        // them worked out from the host -- the links run at once from its
        // memory (Chromium's `concurrent_links`): only what is asked is
        // the build's.
        effective.entries.retain(|key, _| {
            !(format == Format::Gn || key.starts_with("output ") || key.starts_with("checked "))
                || asked.iter().any(|entry| entry.key == *key)
        });
        Ok(effective)
    } else {
        Err(Refused::Differs(differ))
    }
}

#[cfg(test)]
mod tests;
