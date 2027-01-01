// SPDX-License-Identifier: Apache-2.0

//! PipeWire's configuration: `pipewire.conf`, `client.conf` and the others
//! in `/usr/share/pipewire` and `/etc/pipewire`, read as PipeWire 1.6.12
//! reads one (`src/pipewire/conf.c`, `context.c`, `impl-module.c`,
//! `pipewire.c`) -- the two sections that name libraries.
//!
//! ```text
//! context.spa-libs = {
//!     audio.convert.* = audioconvert/libspa-audioconvert
//!     support.*       = support/libspa-support
//! }
//! context.modules = [
//!     { name = libpipewire-module-rt  flags = [ ifexists nofail ] }
//!     { name = libpipewire-module-protocol-native }
//!     { name = libpipewire-module-metadata
//!       condition = [ { module.metadata = !false } ] }
//! ]
//! ```
//!
//! `context.spa-libs` maps the factories a pattern matches to the SPA
//! library that makes them, a path below SPA's plugin directory without
//! its `.so`. `context.modules` lists the modules PipeWire loads, each a
//! name below its module directory -- `<name>.so` there or in a directory
//! below, eight deep -- with flags and a condition over the context's
//! properties. A module PipeWire cannot load ends the context unless its
//! flags say `ifexists` or `nofail` (`conf.c:600-618`); a module whose
//! condition does not hold over the `context.properties` of the file and
//! its drop-ins ([`read_with_drop_ins`]) is not loaded.
//!
//! Refused, besides what [`crate::spa_json`] refuses: what PipeWire refuses
//! (a section of the wrong kind); what it passes by in silence (a section
//! a second time, of which it reads the last; an entry not an object, after
//! which it reads none; a module without a name; a key too long); and what
//! it reads otherwise than it is written (a flag that only contains
//! `ifexists` or `nofail`, which PipeWire matches within words; a name
//! with `../` or a leading `/`, which it strips or keeps below its
//! directory; a key it does not know; a pattern in a condition, which this
//! reader does not evaluate).

use crate::spa_json::{self, Form, Value};

/// The sections that name libraries.
const SECTIONS: [&str; 2] = ["context.spa-libs", "context.modules"];

/// The longest pattern or library PipeWire takes, in bytes as written
/// (`conf.c:583`: buffers of 512).
const LONGEST: usize = 511;

/// What a configuration's sections name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configuration {
    /// `context.spa-libs`, in order.
    pub libraries: Vec<Library>,
    /// `context.modules`, those loaded, in order.
    pub modules: Vec<Module>,
}

/// The SPA library that makes the factories a pattern matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Library {
    /// The pattern, a POSIX extended regular expression searched for in a
    /// factory's name.
    pub factories: String,
    /// The library, below SPA's plugin directory, without its `.so`.
    pub name: String,
}

impl Library {
    /// Its file, below SPA's plugin directory (`pipewire.c:105`).
    #[must_use]
    pub fn file(&self) -> String {
        format!("{}.so", self.name)
    }
}

/// A module PipeWire loads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    /// Its name, below the module directory, without its `.so`.
    pub name: String,
    /// Whether the program bears its absence.
    pub absence_borne: bool,
}

impl Module {
    /// Its file, below the module directory or a directory below it: its
    /// name, a directory in it kept, with `.so` (`impl-module.c:36-52`).
    #[must_use]
    pub fn file(&self) -> String {
        format!("{}.so", self.name)
    }
}

atomos_error::error! {
    /// Why a text is no configuration PipeWire reads as it is written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// No SPA JSON.
        #[error(transparent)]
        Json(#[from] spa_json::Error),
        /// A section PipeWire reads otherwise.
        #[error("{section}: {why}")]
        Section {
            /// The section.
            section: String,
            /// What is wrong in it.
            why: Refusal,
        },
    }
}

atomos_error::error! {
    /// What is wrong with a section.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// `context.spa-libs` not an object, which ends the context
        /// (`conf.c:577-581`).
        #[error("not an object")]
        NotAnObject,
        /// `context.modules` not an array, which ends the context
        /// (`conf.c:759-763`).
        #[error("not an array")]
        NotAnArray,
        /// A section a second time, of which PipeWire reads the last
        /// (`properties.c:276-280`); or under `override.`, which it reads as
        /// the section too (`conf.c:1100-1128`).
        #[error("a second time, or under another name PipeWire reads it by")]
        Twice,
        /// An entry not an object, from which PipeWire reads no more modules
        /// (`conf.c:765`).
        #[error("entry {0} is not an object")]
        NotAModule(usize),
        /// A module without a name, which PipeWire passes by (`conf.c:802`).
        #[error("entry {0} has no name")]
        NoName(usize),
        /// A key PipeWire does not know (`conf.c:794-796`).
        #[error("entry {entry}: the key {key:?} is none PipeWire knows")]
        Key {
            /// The entry, from 0.
            entry: usize,
            /// The key.
            key: String,
        },
        /// A flag other than `ifexists` and `nofail`; PipeWire looks for them
        /// within the text (`conf.c:603-606`).
        #[error("entry {entry}: the flag {flag:?} is neither ifexists nor nofail")]
        Flag {
            /// The entry, from 0.
            entry: usize,
            /// The flag.
            flag: String,
        },
        /// A condition that is not an array of objects (`conf.c:786-791`).
        #[error("entry {0}: a condition not an array of objects")]
        Condition(usize),
        /// A pattern (`~`) in a condition, which this reader does not
        /// evaluate.
        #[error("entry {0}: a pattern in a condition, which is not read here")]
        Pattern(usize),
        /// A name or library with `../`, from which PipeWire strips all before,
        /// or a leading `/`, which it keeps below its directory.
        #[error("{0:?} is no name below the directory")]
        Path(String),
        /// A pattern or a library longer than PipeWire's buffer, or a library
        /// that is no text (`conf.c:583-595`).
        #[error("the library of {0:?} is no text of at most 511 bytes")]
        NotALibrary(String),
        /// WirePlumber's `condition`, which it passes by and loads the module
        /// whatever its condition (`parse-conf-section.c:104-126`).
        #[error("entry {0}: a condition, which WirePlumber passes by")]
        Unconditional(usize),
        /// A module's `name`, `args` or `flags`, a word or a container, that
        /// runs into the next byte, which PipeWire overwrites with the value's
        /// end as it reads it (`conf.c:772-785`): a comment's `#`, a bracket
        /// or a quote it reads otherwise than written.
        #[error("entry {entry}: its {key} runs into the byte after it, which PipeWire overwrites")]
        Overwritten {
            /// The module, from 0.
            entry: usize,
            /// The key.
            key: String,
        },
    }
}

/// Whether the byte after a value read in place, at `end` of `text`, is one
/// PipeWire may overwrite with the value's end and read alike: a blank, a
/// comma, a NUL or none.
fn ends_alone(text: &[u8], end: usize) -> bool {
    matches!(
        text.get(end),
        None | Some(b' ' | b'\t' | b'\r' | b'\n' | b',' | 0)
    )
}

/// Whose reading of `context.modules`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reader {
    /// PipeWire's: a module it cannot load ends the context unless its
    /// flags say otherwise; a condition decides whether it is loaded.
    Pipewire,
    /// WirePlumber's, of its own context and of its client context: a
    /// module it cannot load ends the loading of every later one
    /// (`parse-conf-section.c:130-133`) -- without the native protocol's
    /// it cannot connect and ends (`core.c:859-864`) -- and fails the
    /// client context's component (`client-context.c:328-357`), unless its
    /// flags say otherwise; it knows no condition.
    Wireplumber,
}

/// A configuration, `text`.
///
/// # Errors
///
/// [`Error`]: no SPA JSON, or a section PipeWire refuses or reads otherwise
/// than it is written.
pub fn read(text: &[u8]) -> Result<Configuration, Error> {
    let file = spa_json::read(text)?;
    let properties = properties(text, &file);
    sections(text, &file, &properties)
}

/// A configuration file and its drop-ins, `texts`, in the order PipeWire
/// loads them (`conf.c:476-535`): each read, a condition in any of them
/// over the `context.properties` of all, later ones over earlier ones, as
/// the context holds them when it loads its modules (`context.c`,
/// `pw_context_conf_update_props`).
///
/// # Errors
///
/// Each text's own [`Error`], in its place: no SPA JSON, or a section
/// PipeWire refuses or reads otherwise than it is written.
#[must_use]
pub fn read_with_drop_ins(texts: &[&[u8]]) -> Vec<Result<Configuration, Error>> {
    let files: Vec<Result<Value, spa_json::Error>> =
        texts.iter().map(|text| spa_json::read(text)).collect();
    let properties: Vec<(String, Option<String>)> = texts
        .iter()
        .zip(&files)
        .filter_map(|(text, file)| file.as_ref().ok().map(|file| properties(text, file)))
        .flatten()
        .collect();
    texts
        .iter()
        .zip(files)
        .map(|(text, file)| sections(text, &file?, &properties))
        .collect()
}

/// A file's `context.properties`, each key with its value; none for a
/// `null`, which takes the key away (`properties.c:225-235`).
fn properties(text: &[u8], file: &Value) -> Vec<(String, Option<String>)> {
    file.get("context.properties")
        .and_then(Value::members)
        .unwrap_or_default()
        .iter()
        .map(|member| {
            let value = match &member.value.form {
                Form::Word(word) if word == "null" => None,
                _ => Some(scalar(text, &member.value)),
            };
            (member.key.clone(), value)
        })
        .collect()
}

/// The sections of a file read, `file`, of the text `text`, a condition's
/// properties being `properties`, the last of a key its value.
fn sections(
    text: &[u8],
    file: &Value,
    properties: &[(String, Option<String>)],
) -> Result<Configuration, Error> {
    let members = file.members().unwrap_or_default();
    let property = |key: &str| {
        properties
            .iter()
            .rev()
            .find(|(name, _)| name == key)
            .and_then(|(_, value)| value.clone())
    };
    let mut configuration = Configuration {
        libraries: Vec::new(),
        modules: Vec::new(),
    };
    for section in SECTIONS {
        let refused = |why| Error::Section {
            section: section.to_owned(),
            why,
        };
        let mut found = members.iter().filter(|member| {
            member.key == section
                || member
                    .key
                    .strip_prefix("override.")
                    .is_some_and(|rest| rest.ends_with(section))
        });
        let Some(value) = found.next().map(|member| &member.value) else {
            continue;
        };
        if found.next().is_some() {
            return Err(refused(Refusal::Twice));
        }
        if section == "context.spa-libs" {
            configuration.libraries = libraries(value).map_err(refused)?;
        } else {
            configuration.modules =
                modules(text, value, Reader::Pipewire, &property).map_err(refused)?;
        }
    }
    Ok(configuration)
}

/// A value as PipeWire keeps it in a property: a scalar's text, a
/// container's as written.
fn scalar(text: &[u8], value: &Value) -> String {
    match value.text() {
        Some(scalar) => scalar.to_owned(),
        None => {
            String::from_utf8_lossy(text.get(value.at.clone()).unwrap_or_default()).into_owned()
        }
    }
}

/// `context.spa-libs`.
pub(crate) fn libraries(section: &Value) -> Result<Vec<Library>, Refusal> {
    let members = section.members().ok_or(Refusal::NotAnObject)?;
    members
        .iter()
        .map(|member| {
            let name = member
                .value
                .text()
                // The library's length as written, its quotes and escapes
                // with it, is what PipeWire's buffer holds; the key's is
                // taken as quoted.
                .filter(|_| member.key.len() + 2 <= LONGEST && member.value.at.len() <= LONGEST)
                .ok_or_else(|| Refusal::NotALibrary(member.key.clone()))?;
            Ok(Library {
                factories: member.key.clone(),
                name: below(name)?,
            })
        })
        .collect()
}

/// A name that is one below a directory.
fn below(name: &str) -> Result<String, Refusal> {
    if name.contains("../") || name.starts_with('/') || name.is_empty() {
        return Err(Refusal::Path(name.to_owned()));
    }
    Ok(name.to_owned())
}

/// `context.modules`, as `reader` reads it, a condition's properties by
/// `property`.
pub(crate) fn modules(
    text: &[u8],
    section: &Value,
    reader: Reader,
    property: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<Module>, Refusal> {
    let entries = section.values().ok_or(Refusal::NotAnArray)?;
    let mut out = Vec::new();
    for (entry, value) in entries.iter().enumerate() {
        let members = value.members().ok_or(Refusal::NotAModule(entry))?;
        let mut name = None;
        let mut borne = false;
        let mut loaded = true;
        for member in members {
            let in_place = matches!(member.key.as_str(), "name" | "args" | "flags")
                && !matches!(member.value.form, Form::String(_));
            if in_place && !ends_alone(text, member.value.at.end) {
                return Err(Refusal::Overwritten {
                    entry,
                    key: member.key.clone(),
                });
            }
            match member.key.as_str() {
                "name" => {
                    name = Some(
                        member
                            .value
                            .text()
                            .ok_or(Refusal::NoName(entry))?
                            .to_owned(),
                    );
                }
                "args" => {}
                "flags" => {
                    for flag in flags(&member.value) {
                        match flag {
                            "ifexists" | "nofail" => borne = true,
                            _ => {
                                return Err(Refusal::Flag {
                                    entry,
                                    flag: flag.to_owned(),
                                });
                            }
                        }
                    }
                }
                "condition" if reader == Reader::Pipewire => {
                    loaded = holds(text, &member.value, property).map_err(|why| match why {
                        Unread::Shape => Refusal::Condition(entry),
                        Unread::Pattern => Refusal::Pattern(entry),
                    })?;
                }
                "condition" => return Err(Refusal::Unconditional(entry)),
                key => {
                    return Err(Refusal::Key {
                        entry,
                        key: key.to_owned(),
                    });
                }
            }
        }
        let name = below(&name.ok_or(Refusal::NoName(entry))?)?;
        if loaded {
            out.push(Module {
                name,
                absence_borne: borne,
            });
        }
    }
    Ok(out)
}

/// The words of flags: a string's, split at blanks, or an array's.
fn flags(value: &Value) -> Vec<&str> {
    match &value.form {
        Form::String(text) | Form::Word(text) => text.split_ascii_whitespace().collect(),
        Form::Array(values) => values.iter().filter_map(Value::text).collect(),
        Form::Object(_) => vec!["{"],
    }
}

/// Why a condition or a match is not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unread {
    /// Not an array of objects.
    Shape,
    /// A pattern (`~`).
    Pattern,
}

/// Whether a condition, an array of objects, holds over the properties
/// `property` gives: one of its objects all of whose keys match; an empty
/// array holds (`pw_conf_find_match`, `conf.c:636-738`).
pub(crate) fn holds(
    text: &[u8],
    condition: &Value,
    property: &dyn Fn(&str) -> Option<String>,
) -> Result<bool, Unread> {
    let objects = condition.values().ok_or(Unread::Shape)?;
    let mut any = false;
    for object in objects {
        let members = object.members().ok_or(Unread::Shape)?;
        let mut all = !members.is_empty();
        for member in members {
            // A key past PipeWire's 256 bytes, or a string past its 1,024,
            // is one it passes by or cuts (`conf.c:643-660`).
            let long = match &member.value.form {
                Form::String(decoded) => decoded.len() >= 1024,
                _ => false,
            };
            if member.key.len() + 2 >= 256 || long {
                return Err(Unread::Shape);
            }
            if !matches(text, &member.value, property(&member.key).as_deref())? {
                all = false;
            }
        }
        any |= all;
    }
    Ok(any || objects.is_empty())
}

/// Whether a property, `found`, matches a value of a condition: `null` an
/// absent property, `!` before the value the opposite, the value's text
/// the property's equal (`conf.c:647-718`).
fn matches(text: &[u8], value: &Value, found: Option<&str>) -> Result<bool, Unread> {
    let (written, quoted) = match &value.form {
        Form::String(decoded) => (decoded.clone(), true),
        Form::Word(word) => (word.clone(), false),
        Form::Object(_) | Form::Array(_) => (scalar(text, value), false),
    };
    let (negated, rest) = match written.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, written.as_str()),
    };
    if rest.starts_with('~') {
        return Err(Unread::Pattern);
    }
    let reparsed = negated || !quoted;
    let null = reparsed && rest == "null";
    let wanted = if reparsed {
        rest.strip_prefix('"')
            .and_then(|inner| inner.strip_suffix('"'))
            .unwrap_or(rest)
    } else {
        rest
    };
    let equal = match found {
        None => null,
        Some(_) if null => false,
        Some(found) => found == wanted,
    };
    Ok(equal != negated)
}

#[cfg(test)]
mod tests {
    use super::{Error, Library, Module, Refusal, read, read_with_drop_ins};
    use crate::spa_json;

    /// PipeWire 1.6.12's `pipewire.conf.in` and `client.conf.in`, byte for
    /// byte (MIT).
    const DAEMON: &str = include_str!("../tests/fixtures/pipewire/pipewire.conf.in");
    const CLIENT: &str = include_str!("../tests/fixtures/pipewire/client.conf.in");

    /// A template as meson's `configure_file` makes it, with the values
    /// PipeWire 1.6.12's `src/daemon/meson.build:6-16` and its option's
    /// default give: `@NAME@` replaced, `\@` an `@`.
    fn configured(template: &str) -> String {
        let values = [
            ("@VERSION@", "1.6.12"),
            ("@PIPEWIRE_CONFIG_DIR@", "/etc/pipewire"),
            ("@rtprio_server@", "88"),
            ("@rtprio_client@", "83"),
            ("@session_manager_path@", "/usr/bin/pipewire-media-session"),
            ("@session_manager_args@", ""),
            ("@pipewire_path@", "/usr/bin/pipewire"),
            ("@sm_comment@", "#"),
            ("@pulse_comment@", "#"),
        ];
        let mut out = template.replace("\\@", "\u{0}");
        for (name, value) in values {
            out = out.replace(name, value);
        }
        assert!(!out.contains('@'), "every name of the template is given");
        out.replace('\u{0}', "@")
    }

    fn library(factories: &str, name: &str) -> Library {
        Library {
            factories: factories.to_owned(),
            name: name.to_owned(),
        }
    }

    fn module(name: &str, absence_borne: bool) -> Module {
        Module {
            name: name.to_owned(),
            absence_borne,
        }
    }

    /// Verifies: REQ-IMAGE-332. Technique: partition. Oracle: reference data.
    /// PipeWire 1.6.12's own daemon and client configuration read whole:
    /// every SPA library by its factories, every module its conditions
    /// over the file's properties load, those with `ifexists` or `nofail`
    /// borne; the client's modules all loaded. Held to: PipeWire 1.6.12's
    /// `conf.c:564-813`.
    #[test]
    fn pipewire_s_own_configuration_reads_whole() {
        let daemon = read(configured(DAEMON).as_bytes()).expect("pipewire.conf");
        assert_eq!(daemon.libraries.len(), 10);
        assert_eq!(
            daemon.libraries[0],
            library("audio.convert.*", "audioconvert/libspa-audioconvert")
        );
        assert_eq!(daemon.libraries[8].file(), "support/libspa-support.so");
        let modules: Vec<(&str, bool)> = daemon
            .modules
            .iter()
            .map(|module| (module.name.as_str(), module.absence_borne))
            .collect();
        assert_eq!(
            modules,
            [
                ("libpipewire-module-rt", true),
                ("libpipewire-module-protocol-native", false),
                ("libpipewire-module-profiler", false),
                ("libpipewire-module-metadata", false),
                ("libpipewire-module-spa-device-factory", false),
                ("libpipewire-module-spa-node-factory", false),
                ("libpipewire-module-client-node", false),
                ("libpipewire-module-client-device", false),
                ("libpipewire-module-portal", true),
                ("libpipewire-module-access", false),
                ("libpipewire-module-adapter", false),
                ("libpipewire-module-link-factory", false),
                ("libpipewire-module-session-manager", false),
                ("libpipewire-module-x11-bell", true),
                ("libpipewire-module-jackdbus-detect", true),
            ]
        );
        let client = read(configured(CLIENT).as_bytes()).expect("client.conf");
        assert_eq!(client.modules.len(), 7);
        assert!(client.modules[0].absence_borne);
        assert!(
            client.modules[1..]
                .iter()
                .all(|module| !module.absence_borne)
        );
        assert_eq!(
            client.modules[1].file(),
            "libpipewire-module-protocol-native.so"
        );
    }

    /// Verifies: REQ-IMAGE-332. Technique: partition. Oracle: specification.
    /// A condition holds where one of its objects matches whole: `null` an
    /// absent property, `!` the opposite, a quoted `"null"` the text; an
    /// empty condition holds and `{}` does not; flags as a string or an
    /// array; a module's file its name with `.so`. Held to: `conf.c:620-738`.
    #[test]
    fn conditions_and_flags_are_read_as_pipewire_reads_them() {
        let read_modules =
            |text: &str| read(text.as_bytes()).map(|configuration| configuration.modules);
        let text = "context.properties = { module.a = false module.b = \"null\" }\n\
                    context.modules = [\n\
                      { name = a condition = [ { module.a = !false } ] }\n\
                      { name = b condition = [ { module.b = null } ] }\n\
                      { name = c condition = [ { module.b = \"null\" } ] }\n\
                      { name = d condition = [ { module.x = null } { module.a = x } ] }\n\
                      { name = e condition = [ { module.x = !null } ] }\n\
                      { name = f condition = [ ] flags = \"ifexists nofail\" }\n\
                      { name = g condition = [ { } ] }\n\
                      { name = h condition = [ { module.a = false module.x = !null } ] }\n\
                      { name = sub/i flags = [ nofail ] args = { x = 1 } }\n\
                      { name = j condition = [ { module.a = [ x ] } ] }\n\
                      { name = k condition = [ { module.a = \"!\\\"false\\\"\" } ] }\n\
                    ]";
        assert_eq!(
            read_modules(text),
            Ok(vec![
                module("c", false),
                module("d", false),
                module("f", true),
                module("sub/i", true),
            ])
        );
        assert_eq!(module("sub/i", true).file(), "sub/i.so");
    }

    /// Verifies: REQ-IMAGE-332. Technique: partition. Oracle: specification.
    /// A file and its drop-ins share their `context.properties`, a later
    /// one's over an earlier one's and a `null` taking a key away, and
    /// each condition of any of them is held to them all. Held to:
    /// `conf.c:476-535`, `properties.c:225-235`.
    #[test]
    fn a_file_and_its_drop_ins_decide_conditions_together() {
        let base = b"context.properties = { module.a = true module.b = true module.l = [ 1 ] }\n\
                     context.modules = [ { name = a condition = [ { module.c = true } ] } ]";
        let drop_in = b"context.properties = { module.b = null module.c = true }\n\
                        context.modules = [\n\
                          { name = b condition = [ { module.a = true } ] }\n\
                          { name = c condition = [ { module.b = !null } ] }\n\
                        ]";
        let read: Vec<Vec<Module>> = read_with_drop_ins(&[base, drop_in, b"x = ["])
            .into_iter()
            .take(2)
            .map(|configuration| configuration.expect("read").modules)
            .collect();
        assert_eq!(read, [vec![module("a", false)], vec![module("b", false)]]);
        assert!(read_with_drop_ins(&[b"x = ["])[0].is_err());
    }

    /// Verifies: REQ-IMAGE-332. Technique: boundary. Oracle: specification.
    /// A module's name, arguments or flags that run into a byte PipeWire
    /// overwrites as it reads them in place -- a bracket, a comment's `#`
    /// -- are refused; a blank, a comma or a quoted name's own quote are
    /// not. Held to: `conf.c:772-785`.
    #[test]
    fn a_value_pipewire_overwrites_the_end_of_is_refused() {
        let overwritten = |key: &str| {
            section(
                "context.modules",
                Refusal::Overwritten {
                    entry: 0,
                    key: key.to_owned(),
                },
            )
        };
        reads([
            (
                "context.modules = [ { name = a flags = { } } ]",
                section(
                    "context.modules",
                    Refusal::Flag {
                        entry: 0,
                        flag: "{".to_owned(),
                    },
                ),
            ),
            ("context.modules = [ { name = a} ]", overwritten("name")),
            (
                "context.modules = [ { name = a# c\n flags = [ nofail ] } ]",
                overwritten("name"),
            ),
            (
                "context.modules = [ { name = a flags = [ nofail ]} ]",
                overwritten("flags"),
            ),
            (
                "context.modules = [ { name = a args = { x = 1 }} ]",
                overwritten("args"),
            ),
        ]);
        // A condition's key PipeWire's buffer cannot hold is refused.
        let long = format!(
            "context.modules = [ {{ name = a condition = [ {{ {} = x }} ] }} ]",
            "k".repeat(254)
        );
        assert_eq!(
            read(long.as_bytes()),
            section("context.modules", Refusal::Condition(0))
        );
        for text in [
            "context.modules = [ { name = \"a\"} ]",
            "context.modules = [ { name = a, flags = [ nofail ] } ]",
            "context.modules = [ { name = a\n} ]",
        ] {
            assert!(read(text.as_bytes()).is_ok(), "{text}");
        }
    }

    /// The refusal `why` of the section `section`.
    fn section(section: &str, why: Refusal) -> Result<super::Configuration, Error> {
        Err(Error::Section {
            section: section.to_owned(),
            why,
        })
    }

    /// Each text read as it is said to be.
    fn reads<const N: usize>(rows: [(&str, Result<super::Configuration, Error>); N]) {
        for (text, want) in rows {
            assert_eq!(read(text.as_bytes()), want, "{text}");
        }
    }

    /// Verifies: REQ-IMAGE-332. Technique: partition, boundary. Oracle: specification.
    /// Every `context.spa-libs` PipeWire refuses, passes by in part or
    /// reads otherwise than written is refused, a minimal input each; a
    /// pattern of 509 bytes is read where 510 is refused. Held to:
    /// `conf.c:564-813`, `pipewire.c:235-236`.
    #[test]
    fn every_library_section_pipewire_refuses_or_reads_otherwise_is_refused() {
        let libs = "context.spa-libs";
        reads([
            (
                "context.spa-libs = [ ]",
                section(libs, Refusal::NotAnObject),
            ),
            (
                "context.spa-libs = { a = { } }",
                section(libs, Refusal::NotALibrary("a".to_owned())),
            ),
            (
                "context.spa-libs = { a = ../b }",
                section(libs, Refusal::Path("../b".to_owned())),
            ),
            (
                "context.spa-libs = { a = /b }",
                section(libs, Refusal::Path("/b".to_owned())),
            ),
            (
                "context.spa-libs = { a = b } context.spa-libs = { c = d }",
                section(libs, Refusal::Twice),
            ),
        ]);
        let long =
            |length: usize| format!("context.spa-libs = {{ \"{}\" = b }}", "a".repeat(length));
        assert!(read(long(509).as_bytes()).is_ok());
        assert_eq!(
            read(long(510).as_bytes()),
            section(libs, Refusal::NotALibrary("a".repeat(510)))
        );
    }

    /// Verifies: REQ-IMAGE-332. Technique: partition, boundary. Oracle: specification.
    /// Every `context.modules` PipeWire refuses, passes by in part or
    /// reads otherwise than written is refused, a minimal input each.
    /// Held to: `conf.c:564-813`, `impl-module.c:157-158`.
    #[test]
    fn every_module_section_pipewire_refuses_or_reads_otherwise_is_refused() {
        let mods = "context.modules";
        reads([
            (
                "context.modules = [ ] override.x.context.modules = [ ]",
                section(mods, Refusal::Twice),
            ),
            ("context.modules = { }", section(mods, Refusal::NotAnArray)),
            (
                "context.modules = [ { name = a } b ]",
                section(mods, Refusal::NotAModule(1)),
            ),
            (
                "context.modules = [ { args = { } } ]",
                section(mods, Refusal::NoName(0)),
            ),
            (
                "context.modules = [ { name = [ ] } ]",
                section(mods, Refusal::NoName(0)),
            ),
            (
                "context.modules = [ { name = a nmae = b } ]",
                section(
                    mods,
                    Refusal::Key {
                        entry: 0,
                        key: "nmae".to_owned(),
                    },
                ),
            ),
            (
                "context.modules = [ { name = a flags = [ notifexists ] } ]",
                section(
                    mods,
                    Refusal::Flag {
                        entry: 0,
                        flag: "notifexists".to_owned(),
                    },
                ),
            ),
            (
                "context.modules = [ { name = a flags = \"ifexists,nofail\" } ]",
                section(
                    mods,
                    Refusal::Flag {
                        entry: 0,
                        flag: "ifexists,nofail".to_owned(),
                    },
                ),
            ),
            (
                "context.modules = [ { name = a condition = { } } ]",
                section(mods, Refusal::Condition(0)),
            ),
            (
                "context.modules = [ { name = a condition = [ x ] } ]",
                section(mods, Refusal::Condition(0)),
            ),
            (
                "context.modules = [ { name = a condition = [ { b = \"~x.*\" } ] } ]",
                section(mods, Refusal::Pattern(0)),
            ),
            (
                "context.modules = [ { name = a/../b } ]",
                section(mods, Refusal::Path("a/../b".to_owned())),
            ),
            (
                "context.modules = [ { name = \"\" } ]",
                section(mods, Refusal::Path(String::new())),
            ),
        ]);
        assert!(matches!(
            read(b"context.modules = [ { name = a }"),
            Err(Error::Json(spa_json::Error { .. }))
        ));
    }
}
