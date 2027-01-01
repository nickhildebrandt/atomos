// SPDX-License-Identifier: Apache-2.0

//! WirePlumber's configuration: `wireplumber.conf` in
//! `/usr/share/wireplumber`, read as WirePlumber 0.5.21 reads one
//! (`lib/wp/conf.c`, `lib/wp/json-utils.c`,
//! `lib/wp/private/internal-comp-loader.c`, `parse-conf-section.c`) -- the
//! sections that name libraries.
//!
//! ```text
//! context.modules = [ { name = libpipewire-module-metadata } ]
//! wireplumber.profiles = {
//!   main = { inherits = [ base ]  policy.standard = required }
//!   base = { support.settings = required }
//! }
//! wireplumber.components = [
//!   { name = libwireplumber-module-settings, type = module
//!     provides = support.settings }
//! ]
//! ```
//!
//! A section written twice is merged with what came before -- arrays
//! joined, objects key by key, a value under `override.` in place of what
//! came before (`conf.c:428-500`, `json-utils.c:147-263`). PipeWire's two
//! sections are read as PipeWire reads them ([`crate::pipewire`]), but
//! that WirePlumber knows no condition. A component is loaded where a profile requires the feature it
//! provides, or it provides none, or a loaded component requires or wants
//! it; one a profile disables is not. WirePlumber ends without a component
//! so required -- one the profile requires, one with no feature, or one a
//! component so required requires --, and goes on without any other.
//! `wireplumber.components.rules` merge into or override a component's keys
//! before it is read.
//!
//! A component of type `module` is the file `lib<name>.so` in WirePlumber's
//! module directory, `lib` and `.so` added where its name lacks them
//! (`base-dirs.c:38-50`); one of type `pw-module` or `pw-module-client` is
//! PipeWire's module of its name; the `built-in` `client-context` (or
//! `export-core`, its other name) loads the modules of its arguments'
//! `context.modules`, or seven of its own, into a context of its own, with
//! the SPA libraries of its arguments, the file's or two of its own, and
//! fails without a module whose flags do not say otherwise
//! (`client-context.c:32-66`, `:328-357`). A component of type `profile`
//! or `array`, a list of components of its own, is refused; it is not
//! read here.
//!
//! Refused: what WirePlumber refuses (a file of WirePlumber 0.4, which
//! holds `config/lua` anywhere; a section's name that is no string; a
//! component that is no object or has no type; a feature no component
//! provides; a disabled one a required one requires; a type no loader
//! loads; sections that cannot be merged, which it drops); and what it
//! reads otherwise than it is written (a profile's value other than
//! `required`, `optional` and `disabled`, which it reads as `optional`; a
//! profile's `inherits` that is no array, which it passes by; a rule's
//! pattern where the rule changes what is loaded, which this reader does
//! not evaluate; a module's name with a directory).

use std::collections::{BTreeMap, BTreeSet};

use crate::pipewire::{self, Library, Reader, Unread};
use crate::spa_json::{self, Form, Member, Value};

/// What a configuration's sections name, under one profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configuration {
    /// `context.spa-libs`, in order.
    pub libraries: Vec<Library>,
    /// `context.modules`, in order, each borne where its flags say so.
    pub modules: Vec<pipewire::Module>,
    /// The components the profile loads, in the order they are written.
    pub components: Vec<Component>,
}

/// A component the profile loads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// What it is.
    pub kind: Kind,
    /// The feature it provides; none for one that provides none.
    pub provides: Option<String>,
    /// Whether WirePlumber ends without it.
    pub required: bool,
    /// The SPA libraries of the context of its own it makes: the client
    /// context's (`built-in` `client-context`, or `export-core`, its other
    /// name), from its arguments, else the file's own, else its seven
    /// defaults' two.
    pub libraries: Vec<Library>,
    /// The modules of PipeWire's it loads into that context, each borne
    /// where its flags say so or WirePlumber goes on without the component.
    pub modules: Vec<pipewire::Module>,
}

/// What a component is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A module of WirePlumber's, by its file's name in its module
    /// directory.
    Module(String),
    /// A module of PipeWire's, by its name.
    PipewireModule(String),
    /// A Lua script, by its name below WirePlumber's `scripts`.
    Script(String),
    /// A component of no file: `virtual`, `built-in`, `profile`, `array`.
    Virtual,
}

atomos_error::error! {
    /// Why a text is no configuration WirePlumber reads as it is written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// No SPA JSON.
        #[error(transparent)]
        Json(#[from] spa_json::Error),
        /// A file of WirePlumber 0.4, which WirePlumber refuses (`conf.c:195-234`).
        #[error("a file of WirePlumber 0.4: it holds config/lua")]
        Old,
        /// A section's name that is no string (`conf.c:277-288`).
        #[error("the section's name {0:?} is no string")]
        SectionName(String),
        /// A section in PipeWire's reading.
        #[error(transparent)]
        Pipewire(#[from] pipewire::Error),
        /// Two values of a section that cannot be merged, after which
        /// WirePlumber has neither (`conf.c:458-470`).
        #[error("{0}: values that cannot be merged")]
        Merge(String),
        /// No profile of the name, or one that is no object (`icl.c:852-881`).
        #[error("no profile {0}")]
        NoProfile(String),
        /// A profile's `inherits` that is no array of names, which WirePlumber
        /// passes by (`icl.c:883-908`), or a profile reached through more than
        /// 64.
        #[error("the profile {0}'s inherits is no array of names, or one too deep")]
        Inherits(String),
        /// A feature's state other than `required`, `optional` and `disabled`,
        /// which WirePlumber reads as `optional` (`icl.c:72-89`).
        #[error("the feature {feature}'s state {state:?} is none WirePlumber knows")]
        State {
            /// The feature.
            feature: String,
            /// Its state as written.
            state: String,
        },
        /// A component that is no object, or one without a type
        /// (`icl.c:169-193`).
        #[error("component {0} is no object with a type")]
        NoType(usize),
        /// A type no loader of WirePlumber 0.5.21 loads
        /// (`component-loader.c:174-179`).
        #[error("component {entry}: no loader loads the type {kind:?}")]
        Type {
            /// The component, from 0.
            entry: usize,
            /// Its type.
            kind: String,
        },
        /// A module without a name, or a name with a directory.
        #[error("component {0}: no module's name without a directory")]
        Name(usize),
        /// A list of features that is no array of names, or a feature provided
        /// that is no name, which WirePlumber reads as the text written
        /// (`icl.c:199-201`).
        #[error("component {0}: provides is no name, or requires or wants no array of names")]
        Features(usize),
        /// A feature that no component provides (`icl.c:451-488`).
        #[error("no component provides {0}")]
        Unprovided(String),
        /// A disabled feature a required component requires (`icl.c:463-469`).
        #[error("{0} is disabled, and a required component requires it")]
        Disabled(String),
        /// A key written twice in one object, of which WirePlumber reads the
        /// first (`spa-json.c:903-940`) and a person the last.
        #[error("the key {0} is written twice in one object")]
        Twice(String),
        /// A component of type `profile` or `array`, a list of components of
        /// its own, which this reader does not read
        /// (`internal-comp-loader.c:926-968`).
        #[error("component {entry}: a {kind} of components, which is not read here")]
        Nested {
            /// The component, from 0.
            entry: usize,
            /// Its type.
            kind: String,
        },
        /// A rule this reader cannot apply: one that is no object of `matches`
        /// and `actions`, an action other than `merge` and `override`, or a
        /// pattern where the rule changes what is loaded.
        #[error("component rule {0} is none this reader applies")]
        Rule(usize),
    }
}

/// A feature's state in a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Required,
    Optional,
    Disabled,
}

/// The keys a rule's action may change that decide what is loaded.
const DECIDING: [&str; 6] = ["type", "name", "provides", "requires", "wants", "arguments"];

/// The SPA libraries the client context maps where neither its arguments
/// nor the file name any (`client-context.c:32-35`, WirePlumber 0.5.21).
const CLIENT_LIBRARIES: &str = "{\n\
    audio.convert.* = audioconvert/libspa-audioconvert\n\
    support.* = support/libspa-support\n\
}";

/// The modules the client context loads where its arguments name none
/// (`client-context.c:57-66`, WirePlumber 0.5.21).
const CLIENT_MODULES: &str = "[\n\
    { name = libpipewire-module-rt, flags = [ ifexists, nofail ] }\n\
    { name = libpipewire-module-protocol-native }\n\
    { name = libpipewire-module-client-node }\n\
    { name = libpipewire-module-client-device }\n\
    { name = libpipewire-module-adapter }\n\
    { name = libpipewire-module-spa-node-factory }\n\
    { name = libpipewire-module-metadata }\n\
]";

/// `value` itself where it is no object or one without a key written
/// twice.
fn once(value: &Value) -> Result<&Value, Error> {
    let mut seen = BTreeSet::new();
    for member in value.members().unwrap_or_default() {
        if !seen.insert(member.key.as_str()) {
            return Err(Error::Twice(member.key.clone()));
        }
    }
    Ok(value)
}

/// A configuration, `text`, under the profile `profile` (WirePlumber's own
/// is `main`).
///
/// # Errors
///
/// [`Error`]: what WirePlumber refuses, or what it reads otherwise than it
/// is written.
pub fn read(text: &[u8], profile: &str) -> Result<Configuration, Error> {
    if text.windows(10).any(|window| window == b"config/lua") {
        return Err(Error::Old);
    }
    let file = spa_json::read(text)?;
    let members = file.members().unwrap_or_default();
    for member in members {
        let key = member.key.as_str();
        let numeric = key.parse::<f64>().is_ok() || key.starts_with("0x") || key.starts_with("0X");
        if numeric || matches!(key, "true" | "false" | "null") {
            return Err(Error::SectionName(member.key.clone()));
        }
    }
    let nothing = |_: &str| None;
    let libraries = match section(members, "context.spa-libs")? {
        Some(value) => {
            Some(pipewire::libraries(&value).map_err(|why| wrapped("context.spa-libs", why))?)
        }
        None => None,
    };
    let modules = match section(members, "context.modules")? {
        Some(value) => pipewire::modules(text, &value, Reader::Wireplumber, &nothing)
            .map_err(|why| wrapped("context.modules", why))?,
        None => Vec::new(),
    };
    let profiles = section(members, "wireplumber.profiles")?;
    let mut states = Vec::new();
    resolve(profiles.as_ref(), profile, &mut Vec::new(), &mut states)?;
    let rules = section(members, "wireplumber.components.rules")?;
    let components = section(members, "wireplumber.components")?;
    let components = loaded(
        text,
        components.as_ref(),
        rules.as_ref(),
        &states,
        libraries.as_deref(),
    )?;
    Ok(Configuration {
        libraries: libraries.unwrap_or_default(),
        modules,
        components,
    })
}

/// A refusal of PipeWire's reading of a section.
fn wrapped(section: &str, why: pipewire::Refusal) -> Error {
    Error::Pipewire(pipewire::Error::Section {
        section: section.to_owned(),
        why,
    })
}

/// Every value of a section merged in order, a value under `override.` in
/// place of those before it.
fn section(members: &[Member], name: &str) -> Result<Option<Value>, Error> {
    let mut merged: Option<Value> = None;
    for member in members {
        let replaces = member.key.strip_prefix("override.") == Some(name);
        if replaces {
            merged = Some(member.value.clone());
        } else if member.key == name {
            merged = Some(match merged {
                None => member.value.clone(),
                Some(before) => {
                    merge(&before, &member.value).ok_or_else(|| Error::Merge(name.to_owned()))?
                }
            });
        }
    }
    Ok(merged)
}

/// Two containers merged as `wp_json_utils_merge_containers` merges them:
/// arrays joined; objects with the first's keys the second lacks, then the
/// second's, a container under a key both have merged unless the second
/// writes it under `override.`; none for any other pair.
fn merge(before: &Value, after: &Value) -> Option<Value> {
    let form = match (&before.form, &after.form) {
        (Form::Array(first), Form::Array(second)) => {
            Form::Array(first.iter().chain(second).cloned().collect())
        }
        (Form::Object(first), Form::Object(second)) => {
            let bare = |key: &str| key.strip_prefix("override.").unwrap_or(key).to_owned();
            let mut out: Vec<Member> = first
                .iter()
                .filter(|member| !second.iter().any(|other| bare(&other.key) == member.key))
                .cloned()
                .collect();
            for member in second {
                let key = bare(&member.key);
                let overrides = key != member.key;
                let old = first.iter().find(|old| old.key == key);
                let value = match old {
                    Some(old) if !overrides && member.value.text().is_none() => {
                        merge(&old.value, &member.value)?
                    }
                    _ => member.value.clone(),
                };
                out.push(Member { key, value });
            }
            Form::Object(out)
        }
        _ => return None,
    };
    Some(Value {
        at: after.at.clone(),
        form,
    })
}

/// The most profiles one profile is read through, itself and those it
/// inherits: past them a chain is refused as no profile a person writes,
/// rather than followed as deep as the file is long.
const MOST_PROFILES: usize = 64;

/// The states a profile gives its features, those it inherits first
/// (`icl.c:852-908`).
fn resolve(
    profiles: Option<&Value>,
    name: &str,
    seen: &mut Vec<String>,
    states: &mut Vec<(String, State)>,
) -> Result<(), Error> {
    if seen.iter().any(|done| done == name) {
        return Ok(());
    }
    if seen.len() == MOST_PROFILES {
        return Err(Error::Inherits(name.to_owned()));
    }
    seen.push(name.to_owned());
    let profile = match profiles
        .map(once)
        .transpose()?
        .and_then(|all| all.get(name))
    {
        Some(profile) => once(profile)?.members(),
        None => None,
    }
    .ok_or_else(|| Error::NoProfile(name.to_owned()))?;
    if let Some(inherits) = profile.iter().rev().find(|member| member.key == "inherits") {
        let names = inherits
            .value
            .values()
            .and_then(|names| names.iter().map(Value::text).collect::<Option<Vec<_>>>())
            .ok_or_else(|| Error::Inherits(name.to_owned()))?;
        for inherited in names {
            resolve(profiles, inherited, seen, states)?;
        }
    }
    for member in profile.iter().filter(|member| member.key != "inherits") {
        let state = match member.value.text() {
            Some("required") => State::Required,
            Some("optional") => State::Optional,
            Some("disabled") => State::Disabled,
            _ => {
                return Err(Error::State {
                    feature: member.key.clone(),
                    state: member.value.text().unwrap_or("a container").to_owned(),
                });
            }
        };
        states.retain(|(feature, _)| *feature != member.key);
        states.push((member.key.clone(), state));
    }
    Ok(())
}

/// A component's keys after the rules, and what the profile says of it.
struct Read {
    kind: Kind,
    provides: Option<String>,
    state: State,
    requires: Vec<String>,
    wants: Vec<String>,
    libraries: Vec<Library>,
    modules: Vec<pipewire::Module>,
}

/// The components the profile loads (`icl.c:437-559`), the file's own
/// `context.spa-libs` being `libraries`.
fn loaded(
    text: &[u8],
    components: Option<&Value>,
    rules: Option<&Value>,
    states: &[(String, State)],
    libraries: Option<&[Library]>,
) -> Result<Vec<Component>, Error> {
    let Some(components) = components else {
        return Ok(Vec::new());
    };
    let entries = components.values().ok_or(Error::NoType(0))?;
    let read = entries
        .iter()
        .enumerate()
        .map(|(entry, value)| component(text, (entry, value), rules, states, libraries))
        .collect::<Result<Vec<Read>, Error>>()?;
    let mut visited = vec![false; read.len()];
    let mut required = vec![false; read.len()];
    let roots: Vec<usize> = (0..read.len())
        .filter(|at| read[*at].state == State::Required)
        .collect();
    // The last component that provides a feature is its provider.
    let mut providers = BTreeMap::new();
    for (at, component) in read.iter().enumerate() {
        if let Some(feature) = &component.provides {
            providers.insert(feature.as_str(), at);
        }
    }
    for root in roots {
        required[root] = true;
        visit(&read, &providers, root, &mut visited, &mut required)?;
    }
    Ok(read
        .into_iter()
        .zip(visited.iter().zip(&required))
        .filter(|(_, (visited, _))| **visited)
        .map(|(component, (_, required))| Component {
            kind: component.kind,
            provides: component.provides,
            required: *required,
            libraries: component.libraries,
            modules: component
                .modules
                .into_iter()
                .map(|module| pipewire::Module {
                    absence_borne: module.absence_borne || !*required,
                    ..module
                })
                .collect(),
        })
        .collect())
}

/// The component of the profile's entry `entry`, the rules applied to its
/// keys (`icl.c:437-559`).
fn component(
    text: &[u8],
    (entry, value): (usize, &Value),
    rules: Option<&Value>,
    states: &[(String, State)],
    libraries: Option<&[Library]>,
) -> Result<Read, Error> {
    let mut keys: Vec<Member> = once(value)?.members().ok_or(Error::NoType(entry))?.to_vec();
    if let Some(rules) = rules {
        apply(text, rules, &mut keys)?;
    }
    let get = |key: &str| {
        keys.iter()
            .rev()
            .find(|member| member.key == key)
            .map(|member| &member.value)
    };
    let kind = get("type")
        .and_then(Value::text)
        .ok_or(Error::NoType(entry))?;
    let name = get("name").and_then(Value::text);
    let named = || {
        name.filter(|name| !name.is_empty())
            .ok_or(Error::Name(entry))
    };
    let kind = match kind {
        "module" => {
            let name = named()?;
            if name.contains('/') {
                return Err(Error::Name(entry));
            }
            let prefix = if name.starts_with("lib") { "" } else { "lib" };
            let suffix = if name.as_bytes().ends_with(b".so") {
                ""
            } else {
                ".so"
            };
            Kind::Module(format!("{prefix}{name}{suffix}"))
        }
        "pw-module" | "pw-module-client" => Kind::PipewireModule(named()?.to_owned()),
        "script/lua" => Kind::Script(named()?.to_owned()),
        "virtual" | "built-in" => Kind::Virtual,
        "profile" | "array" => {
            return Err(Error::Nested {
                entry,
                kind: kind.to_owned(),
            });
        }
        other => {
            return Err(Error::Type {
                entry,
                kind: other.to_owned(),
            });
        }
    };
    let list = |key: &str| -> Result<Vec<String>, Error> {
        get(key).map_or(Ok(Vec::new()), |value| {
            value
                .values()
                .and_then(|names| {
                    names
                        .iter()
                        .map(|name| name.text().map(str::to_owned))
                        .collect()
                })
                .ok_or(Error::Features(entry))
        })
    };
    let provides = match get("provides") {
        Some(value) => Some(value.text().ok_or(Error::Features(entry))?.to_owned()),
        None => None,
    };
    let state = match &provides {
        None => State::Required,
        Some(feature) => states
            .iter()
            .find(|(known, _)| known == feature)
            .map_or(State::Optional, |(_, state)| *state),
    };
    let client = kind == Kind::Virtual
        && get("type").and_then(Value::text) == Some("built-in")
        && matches!(name, Some("client-context" | "export-core"));
    let (libraries, modules) = if client {
        client_sections(text, get("arguments"), libraries, entry)?
    } else {
        (Vec::new(), Vec::new())
    };
    Ok(Read {
        kind,
        provides,
        state,
        requires: list("requires")?,
        wants: list("wants")?,
        libraries,
        modules,
    })
}

/// The SPA libraries and modules of the client context: its arguments'
/// `context.spa-libs`, else the file's own (`libraries`), else
/// [`CLIENT_LIBRARIES`]; its arguments' `context.modules`, else
/// [`CLIENT_MODULES`] (`client-context.c:328-357`).
fn client_sections(
    text: &[u8],
    arguments: Option<&Value>,
    libraries: Option<&[Library]>,
    entry: usize,
) -> Result<(Vec<Library>, Vec<pipewire::Module>), Error> {
    let nothing = |_: &str| None;
    let refused =
        |section: &'static str| move |why| wrapped(&format!("component {entry}'s {section}"), why);
    let arguments = arguments.map(once).transpose()?;
    let argument = |key: &str| arguments.and_then(|arguments| arguments.get(key));
    let defaults = spa_json::read(
        format!("libraries = {CLIENT_LIBRARIES} modules = {CLIENT_MODULES}").as_bytes(),
    )?;
    let libraries = match (argument("context.spa-libs"), libraries) {
        (Some(own), _) => pipewire::libraries(own).map_err(refused("context.spa-libs"))?,
        (None, Some(file)) => file.to_vec(),
        (None, None) => {
            let written = defaults.get("libraries").ok_or(Error::NoType(entry))?;
            pipewire::libraries(written).map_err(refused("context.spa-libs"))?
        }
    };
    let modules = if let Some(own) = argument("context.modules") {
        pipewire::modules(text, own, Reader::Wireplumber, &nothing)
    } else {
        let written = defaults.get("modules").ok_or(Error::NoType(entry))?;
        pipewire::modules(b"", written, Reader::Wireplumber, &nothing)
    }
    .map_err(refused("context.modules"))?;
    Ok((libraries, modules))
}

/// `add_component`: a component and those it requires and wants, depth
/// first, marking what a strongly required one requires as required -- by
/// a stack of its own, as a chain of requirements may be as long as the
/// file.
fn visit(
    read: &[Read],
    providers: &BTreeMap<&str, usize>,
    root: usize,
    visited: &mut [bool],
    required: &mut [bool],
) -> Result<(), Error> {
    let provider = |feature: &str| {
        providers
            .get(feature)
            .copied()
            .ok_or_else(|| Error::Unprovided(feature.to_owned()))
    };
    let mut stack = vec![(root, true)];
    while let Some((at, strongly)) = stack.pop() {
        if visited[at] || read[at].state == State::Disabled {
            continue;
        }
        visited[at] = true;
        let mut next = Vec::new();
        for feature in &read[at].requires {
            let found = provider(feature)?;
            if strongly {
                if read[found].state == State::Disabled {
                    return Err(Error::Disabled(feature.clone()));
                }
                required[found] = true;
            }
            next.push((found, strongly));
        }
        for feature in &read[at].wants {
            next.push((provider(feature)?, false));
        }
        stack.extend(next.into_iter().rev());
    }
    Ok(())
}

/// The rules of `wireplumber.components.rules` applied to a component's
/// keys (`icl.c:91-159`): where one of a rule's `matches` holds, each of
/// its actions' keys set, or under `merge` a container merged.
fn apply(text: &[u8], rules: &Value, keys: &mut Vec<Member>) -> Result<(), Error> {
    let rules = rules.values().ok_or(Error::Rule(0))?;
    for (index, rule) in rules.iter().enumerate() {
        let refused = || Error::Rule(index);
        let (Some(matches), Some(actions)) = (
            once(rule)?.get("matches"),
            rule.get("actions")
                .map(once)
                .transpose()?
                .and_then(Value::members),
        ) else {
            return Err(refused());
        };
        // An action WirePlumber does not know fails the profile where the
        // rule matches (`icl.c:107-114`); refused whether or not it does,
        // since a pattern is not evaluated here.
        if actions
            .iter()
            .any(|action| !matches!(action.key.as_str(), "merge" | "override"))
        {
            return Err(refused());
        }
        let deciding = actions.iter().any(|action| {
            action.value.members().is_some_and(|set| {
                set.iter()
                    .any(|member| DECIDING.contains(&member.key.as_str()))
            })
        });
        let property = |key: &str| {
            keys.iter()
                .rev()
                .find(|member| member.key == key)
                .map(|member| match member.value.text() {
                    Some(text) => text.to_owned(),
                    None => String::from_utf8_lossy(
                        text.get(member.value.at.clone()).unwrap_or_default(),
                    )
                    .into_owned(),
                })
        };
        let holds = match pipewire::holds(text, matches, &property) {
            Ok(holds) => holds && !matches.values().is_some_and(<[Value]>::is_empty),
            Err(Unread::Pattern) if !deciding => false,
            Err(_) => return Err(refused()),
        };
        if !holds {
            continue;
        }
        for action in actions {
            let merging = action.key == "merge";
            for member in action.value.members().ok_or_else(refused)? {
                let old = keys.iter().rposition(|old| old.key == member.key);
                let value = match old {
                    Some(old) if merging && keys[old].value.text().is_none() => {
                        merge(&keys[old].value, &member.value)
                            .unwrap_or_else(|| member.value.clone())
                    }
                    _ => member.value.clone(),
                };
                keys.retain(|old| old.key != member.key);
                keys.push(Member {
                    key: member.key.clone(),
                    value,
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Component, Error, Kind, Library, read};
    use crate::pipewire;

    /// WirePlumber 0.5.21's `wireplumber.conf`, byte for byte (MIT).
    const OWN: &[u8] = include_bytes!("../tests/fixtures/wireplumber/wireplumber.conf");

    fn component(kind: Kind, provides: Option<&str>, required: bool) -> Component {
        Component {
            kind,
            provides: provides.map(str::to_owned),
            required,
            libraries: Vec::new(),
            modules: Vec::new(),
        }
    }

    /// Verifies: REQ-IMAGE-333. Technique: partition. Oracle: reference data.
    /// WirePlumber 0.5.21's own configuration read whole under its profile
    /// `main`: its SPA libraries and PipeWire's modules, the real-time one
    /// borne by its flags, the native protocol and metadata not;
    /// its components, the Lua scripting module required through the rule
    /// that makes every script require it, the settings module required
    /// by the profile, some components loaded only as wanted -- the client
    /// context among them, so that each of its modules is borne --; and under
    /// `video-only` no Bluetooth module. Held to: WirePlumber
    /// 0.5.21's `conf.c:428-500`, `icl.c:72-595`.
    #[test]
    fn wireplumber_s_own_configuration_reads_whole() {
        let main = read(OWN, "main").expect("main");
        assert_eq!(main.libraries.len(), 6);
        assert_eq!(main.modules.len(), 3);
        assert_eq!(
            main.modules
                .iter()
                .map(|module| (module.name.as_str(), module.absence_borne))
                .collect::<Vec<_>>(),
            [
                ("libpipewire-module-rt", true),
                ("libpipewire-module-protocol-native", false),
                ("libpipewire-module-metadata", false),
            ]
        );
        let module = |name: &str| {
            main.components
                .iter()
                .find(|component| component.kind == Kind::Module(name.to_owned()))
                .cloned()
        };
        assert_eq!(
            module("libwireplumber-module-lua-scripting.so"),
            Some(component(
                Kind::Module("libwireplumber-module-lua-scripting.so".to_owned()),
                Some("support.lua-scripting"),
                true
            ))
        );
        assert_eq!(
            module("libwireplumber-module-settings.so").map(|found| found.required),
            Some(true)
        );
        let client = main
            .components
            .iter()
            .find(|found| found.provides.as_deref() == Some("support.client-context"))
            .expect("the client context");
        // Under `main` only wanted components require the client context:
        // WirePlumber goes on without it, and so without its modules.
        assert!(!client.required);
        assert_eq!(client.libraries, main.libraries);
        let modules: Vec<(&str, bool)> = client
            .modules
            .iter()
            .map(|module| (module.name.as_str(), module.absence_borne))
            .collect();
        assert_eq!(
            modules,
            [
                ("libpipewire-module-rt", true),
                ("libpipewire-module-protocol-native", true),
                ("libpipewire-module-client-node", true),
                ("libpipewire-module-client-device", true),
                ("libpipewire-module-adapter", true),
                ("libpipewire-module-spa-node-factory", true),
                ("libpipewire-module-metadata", true),
            ]
        );
        let video = read(OWN, "video-only").expect("video-only");
        assert!(video.components.len() < main.components.len());
    }

    /// Verifies: REQ-IMAGE-333. Technique: partition. Oracle: specification.
    /// Sections written twice merge, an `override.` in place of what came
    /// before; profiles inherit depth first, their own keys after; a
    /// component without a feature is required, a disabled one not loaded,
    /// an optional one only where a loaded one wants or requires it, and
    /// required where a required one requires it; a rule merges into the
    /// components it matches. Held to: `conf.c:428-500`, `icl.c:91-595`.
    #[test]
    fn components_load_as_the_profile_and_their_requirements_say() {
        let text =
            b"wireplumber.profiles = { p = { inherits = [ q ] a = required d = disabled } }\n\
            wireplumber.profiles = { q = { a = disabled b = optional } }\n\
            wireplumber.components = [\n\
              { name = one, type = module, provides = a, requires = [ b ] }\n\
              { name = libtwo.so, type = module, provides = b }\n\
              { name = three, type = module, provides = c }\n\
              { name = four, type = module, provides = d }\n\
              { name = five, type = pw-module }\n\
            ]\n\
            wireplumber.components = [ { name = six, type = module, provides = e } ]\n\
            override.wireplumber.components.rules = [\n\
              { matches = [ { type = pw-module } ] actions = { merge = { wants = [ e c ] } } }\n\
            ]";
        let components: Vec<(Kind, bool)> = read(text, "p")
            .expect("read")
            .components
            .into_iter()
            .map(|component| (component.kind, component.required))
            .collect();
        let module = |name: &str| Kind::Module(name.to_owned());
        assert_eq!(
            components,
            [
                (module("libone.so"), true),
                (module("libtwo.so"), true),
                (module("libthree.so"), false),
                (Kind::PipewireModule("five".to_owned()), true),
                (module("libsix.so"), false),
            ]
        );
    }

    /// Verifies: REQ-IMAGE-333. Technique: partition. Oracle: specification.
    /// Every file WirePlumber refuses or reads otherwise than written is
    /// refused, a minimal input each. Held to: `conf.c:195-300`,
    /// `icl.c:72-559`, `component-loader.c:174-179`.
    #[test]
    fn every_file_wireplumber_refuses_or_reads_otherwise_is_refused() {
        let profile = "wireplumber.profiles = { main = { a = required } }\n";
        let with = |components: &str| format!("{profile}wireplumber.components = [ {components} ]");
        for (text, want) in [
            ("# config/lua\n".to_owned(), Error::Old),
            ("123 = { }".to_owned(), Error::SectionName("123".to_owned())),
            ("true = { }".to_owned(), Error::SectionName("true".to_owned())),
            (
                "context.modules = [ { name = a } ] context.modules = { }".to_owned(),
                Error::Merge("context.modules".to_owned()),
            ),
            ("x = { }".to_owned(), Error::NoProfile("main".to_owned())),
            (
                "wireplumber.profiles = { main = { inherits = [ gone ] } }".to_owned(),
                Error::NoProfile("gone".to_owned()),
            ),
            (
                "wireplumber.profiles = { main = { inherits = base } }".to_owned(),
                Error::Inherits("main".to_owned()),
            ),
            (
                "wireplumber.profiles = { main = { a = requird } }".to_owned(),
                Error::State {
                    feature: "a".to_owned(),
                    state: "requird".to_owned(),
                },
            ),
            (with("x"), Error::NoType(0)),
            (with("{ name = x provides = a }"), Error::NoType(0)),
            (
                with("{ name = x type = script/python provides = a }"),
                Error::Type {
                    entry: 0,
                    kind: "script/python".to_owned(),
                },
            ),
            (with("{ type = module provides = a }"), Error::Name(0)),
            (with("{ name = d/x type = module provides = a }"), Error::Name(0)),
            (with("{ name = x type = module provides = a requires = b }"), Error::Features(0)),
            (
                with("{ name = x type = module provides = a requires = [ b ] }"),
                Error::Unprovided("b".to_owned()),
            ),
            (
                with("{ name = x type = module provides = a wants = [ b ] }"),
                Error::Unprovided("b".to_owned()),
            ),
            (
                "wireplumber.profiles = { main = { a = required b = disabled } }\n\
                 wireplumber.components = [ { name = x type = module provides = a requires = [ b ] }\n\
                 { name = y type = module provides = b } ]"
                    .to_owned(),
                Error::Disabled("b".to_owned()),
            ),
            (
                format!(
                    "{}wireplumber.components.rules = [ {{ matches = [ {{ name = \"~x\" }} ] actions = {{ merge = {{ requires = [ a ] }} }} }} ]",
                    with("{ name = x type = module provides = a }")
                ),
                Error::Rule(0),
            ),
            (
                format!(
                    "{}wireplumber.components.rules = [ {{ matches = [ {{ name = x }} ] actions = {{ update-props = {{ }} }} }} ]",
                    with("{ name = x type = module provides = a }")
                ),
                Error::Rule(0),
            ),
        ] {
            assert_eq!(read(text.as_bytes(), "main"), Err(want), "{text}");
        }
        // A rule with a pattern that only orders components is passed by.
        let ordering = format!(
            "{}wireplumber.components.rules = [ {{ matches = [ {{ name = \"~x\" }} ] actions = {{ merge = {{ before = [ a ] }} }} }} ]",
            with("{ name = x type = module provides = a }")
        );
        assert!(read(ordering.as_bytes(), "main").is_ok());
    }

    /// Verifies: REQ-IMAGE-333. Technique: partition. Oracle: specification.
    /// Profiles written in two sections merge, one inherited twice is read
    /// once, a file without components loads none; a condition in
    /// WirePlumber's modules, a client context's arguments PipeWire refuses,
    /// a rule without actions and one that merges a container into another
    /// kind are refused, and a rule matches a container by its text. Held
    /// to: `conf.c:428-500`, `icl.c:91-159`, `:852-908`,
    /// `parse-conf-section.c:104-126`.
    #[test]
    fn sections_merge_and_what_wireplumber_cannot_read_is_refused() {
        let merged = read(
            b"wireplumber.profiles = { main = { inherits = [ p p ] } p = { } }\n\
              wireplumber.profiles = { main = { a = required } }\n\
              wireplumber.components = [ { name = x, type = module, provides = a } ]",
            "main",
        )
        .expect("read");
        assert_eq!(
            merged
                .components
                .iter()
                .map(|component| component.required)
                .collect::<Vec<_>>(),
            [true]
        );
        assert_eq!(
            read(b"wireplumber.profiles = { main = { } }", "main").map(|read| read.components),
            Ok(Vec::new())
        );
        let profiles = "wireplumber.profiles = { main = { } }\n";
        let section = |section: &str, why| {
            Error::Pipewire(pipewire::Error::Section {
                section: section.to_owned(),
                why,
            })
        };
        let rule = |action: &str| {
            format!(
                "{profiles}wireplumber.components = [ {{ name = x, type = module, wants = [ ] }} ]\n\
                 wireplumber.components.rules = [ {{ matches = [ {{ wants = \"[ ]\" }} ] {action} }} ]"
            )
        };
        for (text, want) in [
            (
                format!("{profiles}context.modules = [ {{ name = a condition = [ ] }} ]"),
                section("context.modules", pipewire::Refusal::Unconditional(0)),
            ),
            (
                format!(
                    "{profiles}wireplumber.components = [ {{ name = client-context, type = built-in, \
                     arguments = {{ context.modules = {{ }} }} }} ]"
                ),
                section(
                    "component 0's context.modules",
                    pipewire::Refusal::NotAnArray,
                ),
            ),
            (rule(""), Error::Rule(0)),
            (
                rule("actions = { merge = { wants = { } } }"),
                Error::Features(0),
            ),
        ] {
            assert_eq!(read(text.as_bytes(), "main"), Err(want), "{text}");
        }
    }

    /// Verifies: REQ-IMAGE-333. Technique: partition. Oracle: specification.
    /// A key written twice in the profiles, a profile, a component or a
    /// rule is refused, as WirePlumber reads the first and a person the
    /// last; an action it does not know is refused behind a pattern too,
    /// a feature provided that is no name, and a profile past the 64th of
    /// a chain of inheritance. Held to:
    /// `spa-json.c:903-940`, `icl.c:107-114`, `:199-201`.
    #[test]
    fn a_key_twice_or_an_unknown_action_is_refused() {
        let profiles = "wireplumber.profiles = { main = { } }\n";
        let rule = |matches: &str| {
            format!(
                "{profiles}wireplumber.components = [ {{ name = x type = module }} ]\n\
                 wireplumber.components.rules = [ {{ matches = [ {{ name = {matches} }} ] \
                 actions = {{ update-props = {{ }} }} }} ]"
            )
        };
        for (text, want) in [
            (
                "wireplumber.profiles = { main = { } main = { a = required } }".to_owned(),
                Error::Twice("main".to_owned()),
            ),
            (
                "wireplumber.profiles = { main = { a = required a = disabled } }".to_owned(),
                Error::Twice("a".to_owned()),
            ),
            (
                format!(
                    "{profiles}wireplumber.components = [ {{ name = x name = y type = module }} ]"
                ),
                Error::Twice("name".to_owned()),
            ),
            (rule("\"~y\""), Error::Rule(0)),
            (
                format!(
                    "wireplumber.profiles = {{ main = {{ inherits = [ p1 ] }} {} }}",
                    (1..64)
                        .map(|at| format!("p{at} = {{ inherits = [ p{} ] }} ", at + 1))
                        .collect::<Vec<_>>()
                        .concat()
                ),
                Error::Inherits("p64".to_owned()),
            ),
            (
                format!(
                    "{profiles}wireplumber.components = [ {{ name = x type = module provides = [ a ] }} ]"
                ),
                Error::Features(0),
            ),
        ] {
            assert_eq!(read(text.as_bytes(), "main"), Err(want), "{text}");
        }
    }

    /// Verifies: REQ-IMAGE-333. Technique: partition. Oracle: specification.
    /// The client context, by either of its names, maps the SPA libraries
    /// of its arguments, else the file's, else two of its own; a list of
    /// components of its own is refused. Held to: `client-context.c:32-35`,
    /// `:328-357`, `internal-comp-loader.c:783-787`, `:926-968`.
    #[test]
    fn the_client_context_maps_the_libraries_it_is_given_or_its_own() {
        let libraries = |file: &str, name: &str, arguments: &str| {
            let text = format!(
                "{file}wireplumber.profiles = {{ main = {{ }} }}\n\
                 wireplumber.components = [ {{ name = {name} type = built-in {arguments} }} ]"
            );
            read(text.as_bytes(), "main")
                .expect("read")
                .components
                .iter()
                .flat_map(|component| component.libraries.iter().map(Library::file))
                .collect::<Vec<_>>()
        };
        let own = [
            "audioconvert/libspa-audioconvert.so",
            "support/libspa-support.so",
        ];
        assert_eq!(libraries("", "export-core", ""), own);
        assert_eq!(libraries("", "client-context", ""), own);
        let file = "context.spa-libs = { a.* = a/liba }\n";
        assert_eq!(libraries(file, "client-context", ""), ["a/liba.so"]);
        let arguments = "arguments = { context.spa-libs = { b.* = b/libb } }";
        assert_eq!(libraries(file, "client-context", arguments), ["b/libb.so"]);
        assert_eq!(libraries("", "settings-instance", ""), Vec::<String>::new());
        let nested = "wireplumber.profiles = { main = { } }\n\
             wireplumber.components = [ { type = array arguments = [ { name = x type = module } ] } ]";
        assert_eq!(
            read(nested.as_bytes(), "main"),
            Err(Error::Nested {
                entry: 0,
                kind: "array".to_owned(),
            })
        );
    }
}
