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
//! | `autotools` | `config.log`, configured with `--enable-option-checking=fatal` | the conditional, definition, output variable or line of `configure`'s summary the switch names ([`Symbol`]), a definition or an output variable by its value |
//! | `make` (OpenSSL) | what `perl configdata.pm --options` prints | its feature, enabled or disabled |
//! | `cmake` | `CMakeCache.txt`, configured with `-DCMAKE_BUILD_TYPE=Release`, held | its cache entry's value, of a type the project declared: not `UNINITIALIZED` (given, never declared), and not `INTERNAL` or `STATIC`, which hide it from the user -- `cmake_dependent_option` keeps a value given there while its dependency is unmet and builds with its forced one |
//! | `cargo` | what `cargo tree --prefix none --format '{p}\t{f}'` prints | the root's features |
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

use super::profile::{CMAKE_RELEASE, MESON_RELEASE};
use super::system::{Build, Symbol, Toggle};

/// The record a build system writes of what it took, one per kind of
/// build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    /// What OpenSSL's `perl configdata.pm --options` prints: every feature,
    /// enabled or disabled with its reason.
    Openssl,
    /// `CMake`'s `CMakeCache.txt`: every cache entry, its type and value.
    Cmake,
    /// What `cargo tree --prefix none --format '{p}\t{f}'` prints: every
    /// crate the build compiles with its features, the root first.
    Cargo,
}

impl Format {
    /// The record of a build of `build`'s kind; none where nothing reads
    /// one ([`Build::read`]): the kernel's headers, which take no switch,
    /// and an autotools build that says why its record is unread.
    #[must_use]
    pub fn of(build: &Build) -> Option<Self> {
        match build {
            Build::Autotools(_) if build.read() => Some(Self::Autoconf),
            Build::Autotools(_) | Build::Headers(_) => None,
            Build::Kernel(_) => Some(Self::Kconfig),
            Build::Meson(_) => Some(Self::Meson),
            Build::Make(_) => Some(Self::Openssl),
            Build::Cmake(_) => Some(Self::Cmake),
            Build::Cargo(_) => Some(Self::Cargo),
        }
    }
}

impl fmt::Display for Format {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Kconfig => "the kernel's .config",
            Self::Meson => "meson's intro-buildoptions.json",
            Self::Autoconf => "autoconf's config.log",
            Self::Openssl => "OpenSSL's configdata.pm --options",
            Self::Cmake => "CMake's CMakeCache.txt",
            Self::Cargo => "cargo tree's features",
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
            Self::Openssl => openssl(text, refused)?,
            Self::Cmake => cmake(text, refused)?,
            Self::Cargo => cargo(text, refused)?,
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
fn identifier(name: &str) -> bool {
    name.bytes()
        .next()
        .is_some_and(|first| !first.is_ascii_digit())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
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

/// One option of meson's `intro-buildoptions.json`: its name and value;
/// meson's other fields (section, type, choices, description) are not what
/// a switch is held to.
#[derive(serde::Deserialize)]
struct MesonOption {
    name: String,
    value: serde_json::Value,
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
    let options: Vec<MesonOption> = serde_json::from_str(text).map_err(|error| {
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
            serde_json::Value::Bool(value) => value.to_string(),
            serde_json::Value::Number(value) => value.to_string(),
            serde_json::Value::String(value) => value,
            serde_json::Value::Array(values) => {
                let strings: Option<Vec<String>> = values
                    .into_iter()
                    .map(|value| match value {
                        serde_json::Value::String(value) => Some(value),
                        _ => None,
                    })
                    .collect();
                strings
                    .ok_or_else(|| named("an array holds a value that is no string"))?
                    .join(",")
            }
            serde_json::Value::Null | serde_json::Value::Object(_) => {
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
    if let Some(definitions) = heading(&lines, "confdefs.h.") {
        for (offset, line) in lines.iter().enumerate().skip(definitions + 2) {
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
                .filter(|(name, _)| identifier(name))
            else {
                return Err(refused(
                    line_number,
                    "a line of confdefs.h is #define NAME value",
                ));
            };
            // A definition made twice is the C preprocessor's to judge; the
            // record holds the last, which the compiler sees.
            entries.insert(format!("define {name}"), value.to_owned());
        }
    }
    summary(&lines, &mut entries, &refused)?;
    Ok(entries)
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

/// `CMake`'s `CMakeCache.txt`: `KEY:TYPE=VALUE` entries (a key with a colon
/// in double quotes), `//` and `#` comments, empty lines. An entry of type
/// `UNINITIALIZED` -- a variable given on the command line that the project
/// never declared -- is no option of the project, and not an entry. One of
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
            "UNINITIALIZED" => continue,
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

/// One switch a recipe asks, as its build's record says it: the entry it
/// is held to and the value it must have there -- none where the record
/// holds no entry for what is asked (a symbol not set, a definition not
/// made, a feature not on).
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// Cargo's features.
    Cargo,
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
        (Named::Make, Toggle::Set(..)) => return Err(Unheld::Valued),
        (Named::Meson | Named::Make, _) => Some(chosen(toggle, "enabled", "disabled")),
        (Named::Cmake, _) => Some(chosen(toggle, "ON", "OFF")),
        (Named::Cargo, _) => toggle.turns_on().then(|| "enabled".to_owned()),
    };
    Ok(Requested {
        switch: spelled.to_owned(),
        key: toggle.name().to_string(),
        value,
    })
}

/// What an autotools switch spelled `spelled` asks of `config.log`: the
/// conditional, definition, summary line or output variable `symbol` it
/// decides, and its value there -- every autotools switch has one; what
/// `records` says where the package records it otherwise.
pub(crate) fn autotools(
    spelled: &str,
    toggle: &Toggle,
    symbol: Symbol,
    records: Option<String>,
) -> Requested {
    let (key, value) = match symbol {
        Symbol::Conditional(conditional) => (
            format!("conditional {conditional}"),
            Some(chosen(toggle, "true", "false")),
        ),
        Symbol::Define(define) => (
            format!("define {define}"),
            records.or_else(|| toggle.turns_on().then(|| "1".to_owned())),
        ),
        Symbol::Summary(label) => (
            format!("summary {label}"),
            Some(chosen(toggle, "yes", "no")),
        ),
        Symbol::Output(variable) => (
            format!("output {variable}"),
            Some(records.unwrap_or_else(|| {
                toggle
                    .value()
                    .map_or_else(|| chosen(toggle, "yes", "no"), str::to_owned)
            })),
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
    /// ([`crate::system::Switch::held`]), and what the plan itself asks of
    /// it: meson's `auto_features=disabled` and the release configuration
    /// -- meson's `buildtype=release`, `CMake`'s `CMAKE_BUILD_TYPE=Release`
    /// -- which a project's own `default_options` or a cache entry it
    /// forces could otherwise replace unseen. The build type is held, not
    /// the flags a project sets for it. A switch the record holds no form
    /// of, as its recipe says, is passed over.
    #[must_use]
    pub fn all(build: &Build) -> Vec<Self> {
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
            _ => Vec::new(),
        };
        requested.extend(
            build
                .switches()
                .iter()
                .filter_map(|switch| switch.held().ok().cloned()),
        );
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
        (Format::Autoconf, Some("")) if key.starts_with("define ") => {
            "defined as nothing".to_owned()
        }
        // A string option set to nothing (`clear`), said so that it reads
        // as a value and no line ends in a space.
        (Format::Meson | Format::Cmake, Some("")) => "''".to_owned(),
        (_, Some(value)) => value.to_owned(),
        (Format::Kconfig, None) => format!("# CONFIG_{key} is not set"),
        (Format::Autoconf, None) if key.starts_with("define ") => "not defined".to_owned(),
        (Format::Cargo, None) => "not enabled".to_owned(),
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

/// The record `text` of a build of `build`, read and held to every switch
/// it asks: the effective switches, where the build took each as asked.
///
/// # Errors
///
/// [`Refused`]: a record that is not one, or each switch the build took
/// otherwise, with its requested and its effective value.
pub fn held(build: &Build, text: &str) -> Result<Effective, Refused> {
    let format = Format::of(build).ok_or(Refused::Unrecorded(build.kind()))?;
    let requested = Requested::all(build);
    let effective = format.read(text)?;
    let differ = differences(format, &requested, &effective);
    if differ.is_empty() {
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
    use crate::system::Build;

    fn build(text: &str) -> Build {
        atomos_yaml::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// A build of `kind` with `switches`, each `toggle: name`, its
    /// citation and reason, and `extra` lines (an autotools symbol).
    fn switched(kind: &str, switches: &[(&str, &str)], extra: &str) -> Build {
        let mut text = format!("{kind}:\n  switches:\n");
        for (toggle, name) in switches {
            let _ = write!(
                text,
                "    - {toggle}: {name}\n      verified_in: [a:1]\n      reason: {{row: M24.2}}\n{extra}"
            );
        }
        build(&text)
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
        let Err(Refused::Differs(differ)) = held(&kernel, effective) else {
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
        let Err(Refused::Differs(differ)) = held(&kernel, other) else {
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
        let kept = held(&kernel, taken).expect("taken as asked");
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
            Requested::all(build)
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
                "{kind}:\n  switches:\n    - set: c\n      value: v\n      verified_in: [a:1]\n      \
                 reason: {{row: M24.2}}\n"
            ))
        };
        assert_eq!(
            said(&valued("meson")),
            ["buildtype release", "auto_features disabled", "c v"]
        );
        assert_eq!(said(&valued("cmake")), ["CMAKE_BUILD_TYPE Release", "c v"]);
        assert_eq!(said(&valued("kernel")), ["CONFIG_c=v"]);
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
    /// Oracle: each format's own definition: Kconfig's `.config` lines, meson's introspection array, autoconf's
    /// exit trap in `configure`, `configdata.pm`'s printer, `CMake`'s cache
    /// syntax, cargo tree's `{p}\t{f}`.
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
        let log = "configure: a test said ## Output variables. ## in passing\n\
                   ## ----------------- ##\n## Output variables. ##\n## ----------------- ##\n\n\
                   \n\n# the parts of a value of several lines, sorted apart\n'\n\
                   A_TRUE=''\nA_FALSE='#'\nB_TRUE='#'\nCFLAGS='-O2'\nBARE=x\nQUOTED='it'\\''s'\n\
                   LINES='one\nODD='x'y\ntwo'\n\n## ------------------- ##\n## File substitutions. ##\n\
                   ## ------------------- ##\n\nF=''\n\n## ----------- ##\n## confdefs.h. ##\n\
                   ## ----------- ##\n\n/* confdefs.h */\n#define PACKAGE \"x\"\n#define HAVE_X 1\n\
                   #define EMPTY\n\nconfigure: exit 0\n";
        assert_eq!(
            read(Format::Autoconf, log),
            pairs(&[
                ("conditional A", "true"),
                ("conditional B", "false"),
                ("define EMPTY", ""),
                ("define HAVE_X", "1"),
                ("define PACKAGE", "\"x\""),
                ("output A_FALSE", "#"),
                ("output A_TRUE", ""),
                ("output B_TRUE", "#"),
                ("output CFLAGS", "-O2"),
                ("output QUOTED", "it's"),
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
        held(&autotools, &log("#define HAVE_X 1")).expect("taken as asked");
        let Err(Refused::Differs(differ)) = held(&autotools, &log("#define HAVE_X 0")) else {
            panic!("a definition made 0 is refused");
        };
        assert_eq!(
            differ[0].to_string(),
            "--enable-x: requested 1, effective 0"
        );
        let Err(Refused::Differs(differ)) = held(&autotools, &log("#define HAVE_X")) else {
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
        held(&cmake, &format!("{release}DEPENDENT:BOOL=ON\n")).expect("taken as asked");
        let Err(Refused::Differs(differ)) =
            held(&cmake, &format!("{release}DEPENDENT:INTERNAL=ON\n"))
        else {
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
        held(&python, &log("")).expect("taken as asked");
        let Err(Refused::Differs(differ)) = held(&python, trap) else {
            panic!("a summary line absent is refused");
        };
        assert_eq!(
            differ[0].to_string(),
            "--without-python: requested no, effective absent from autoconf's config.log"
        );
    }

    /// Requirement: the effective switches are kept as what the record
    /// holds of the values the build took, the same for the same values
    /// whatever else the record held -- a `config.log`'s host and date --
    /// so that one build's output is another's (review of recipeeffective,
    /// S4). Technique: two records differing only in what is not read.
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
        // The output variables are kept too, an output variable being what
        // a switch of glibc's is held to.
        assert_eq!(
            kept("one"),
            "conditional A\ttrue\nconditional B\tfalse\ndefine HAVE_X\t1\noutput A_TRUE\t\noutput \
             B_TRUE\t#\n"
        );
    }

    /// Requirement: a record that is not one refuses the build as such,
    /// before any switch is held to it; the format of each kind is its
    /// build system's (brief recipeeffective, item 2). Technique: example.
    /// Oracle: the table of the module.
    #[test]
    fn a_record_that_is_not_one_is_refused_and_each_kind_has_its_format() {
        let meson = switched("meson", &[("enable", "a")], "");
        assert!(matches!(held(&meson, "{}"), Err(Refused::Unread(_))));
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
