// SPDX-License-Identifier: Apache-2.0

//! The service units of a finished image as systemd loads them: each unit's
//! file, the machine's before a package's of the same name, and every
//! drop-in over it in the order systemd reads them, as the audit of the
//! image reads them ([`crate::audit`]).

pub(crate) mod reader;
pub(crate) mod started;

use std::collections::{BTreeMap, BTreeSet};

use atomos_modulekit::rootfs::{Content, Rootfs};

/// Where systemd reads the units written for this machine: its own
/// directory, not any module's.
pub(crate) const WRITTEN: &str = "etc/systemd/system/";
/// Where packages ship their units, below those written for the machine.
pub(crate) const SHIPPED: &str = "usr/lib/systemd/system/";

/// The keys of a unit whose value is a command: a service's
/// (systemd.service(5), "Command lines") and a socket's, whose
/// `ExecStopPre` no service has (systemd.socket(5)).
pub(crate) const STARTS: &[&str] = &[
    "ExecCondition",
    "ExecStartPre",
    "ExecStart",
    "ExecStartPost",
    "ExecReload",
    "ExecStop",
    "ExecStopPre",
    "ExecStopPost",
];

/// Where systemd looks for a program a unit names without a path -- its
/// fixed search path, the one a service's `PATH` is too, `/sbin` and
/// `/bin` with it as on a system whose `/usr` is not merged.
pub(crate) const SEARCHED: &[&str] = &[
    "usr/local/sbin",
    "usr/local/bin",
    "usr/sbin",
    "usr/bin",
    "sbin",
    "bin",
];

/// A unit as systemd loads it -- a service, or a socket ([`sockets`]): the
/// file that takes precedence, then every drop-in over it in the order
/// systemd reads them, the `[Unit]` section's assignments of each and its
/// type's own, a line continued with a backslash joined.
#[derive(Clone)]
pub(crate) struct Loaded {
    /// The unit's file, as the image keys it.
    pub(crate) path: String,
    /// Each assignment of its `[Unit]` sections, in order.
    pub(crate) unit: Section,
    /// Each assignment of its type's own sections, in order: a service's
    /// `[Service]`, a socket's `[Socket]`.
    pub(crate) service: Section,
}

/// The assignments of one section of a unit, in order: the key and the value
/// as written.
#[derive(Clone, Default)]
pub(crate) struct Section(Vec<(String, String)>);

impl Section {
    /// Every value assigned `key`, in order, the empty one included -- which
    /// takes back what was assigned before it.
    pub(crate) fn assigned<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> {
        self.0
            .iter()
            .filter(move |(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }

    /// The last value assigned `key`, as systemd reads a single setting.
    pub(crate) fn last<'a>(&'a self, key: &'a str) -> Option<&'a str> {
        self.assigned(key).last()
    }

    /// The values a setting said more than once holds once every
    /// assignment is read -- a list's, a service's commands, its
    /// `ExecCondition=` -- each value kept, and an empty value taking back
    /// every one before it.
    pub(crate) fn values<'a>(&'a self, key: &'a str) -> Vec<&'a str> {
        let mut out = Vec::new();
        for value in self.assigned(key) {
            if value.trim().is_empty() {
                out.clear();
            } else {
                out.push(value);
            }
        }
        out
    }

    /// The words a list setting holds once every assignment is read
    /// ([`Section::values`]).
    pub(crate) fn listed(&self, key: &str) -> Vec<String> {
        self.values(key).into_iter().flat_map(words).collect()
    }

    /// The units a dependency `key` names once every assignment is read:
    /// each value's words added, an empty value taking back none of them --
    /// "dependencies cannot be reset to an empty list" (systemd.unit(5),
    /// of drop-ins).
    /// A name's escapes kept, as systemd reads a list of units
    /// (`config_parse_unit_deps`, `EXTRACT_RETAIN_ESCAPE`): the device of
    /// `wan-two` is `sys-subsystem-net-devices-wan\x2dtwo.device`.
    pub(crate) fn dependencies(&self, key: &str) -> Vec<String> {
        self.assigned(key).flat_map(unit_names).collect()
    }

    /// The conditions the section says once every assignment is read, each
    /// key and value in order: an empty value of any condition takes back
    /// every condition before it, of every kind (systemd.unit(5),
    /// "Conditions and Asserts").
    pub(crate) fn conditions(&self) -> Vec<(&str, &str)> {
        let mut out = Vec::new();
        for (key, value) in &self.0 {
            if !key.starts_with("Condition") {
                continue;
            }
            if value.trim().is_empty() {
                out.clear();
            } else {
                out.push((key.as_str(), value.as_str()));
            }
        }
        out
    }
}

impl Loaded {
    /// Whether it runs as a user of the moment.
    pub(crate) fn of_the_moment(&self) -> bool {
        self.service.last("DynamicUser").is_some_and(yes)
    }

    /// Whether it runs as root: no user named, or root by name or number,
    /// and no user of the moment.
    pub(crate) fn as_root(&self) -> bool {
        !self.of_the_moment()
            && self
                .service
                .last("User")
                .is_none_or(|user| user.is_empty() || user == "root" || user == "0")
    }

    /// Whether it may open a socket of the family `family`, as systemd
    /// reads `RestrictAddressFamilies=`: a list of what is allowed or, with
    /// `~`, of what is not -- which of the two said by the assignment that
    /// finds the list empty; each one after it adds its families where it
    /// says the same and takes them away where it says the other; `none` an
    /// empty list of what is allowed, and an empty assignment an empty list
    /// of what is not, which restricts nothing.
    pub(crate) fn may_open(&self, family: &str) -> bool {
        let (mut allows, mut listed) = (false, BTreeSet::new());
        for value in self.service.assigned("RestrictAddressFamilies") {
            let value = value.trim();
            if value.is_empty() || value == "none" {
                (allows, listed) = (value == "none", BTreeSet::new());
                continue;
            }
            let (says_allowed, families) = match value.strip_prefix('~') {
                Some(denied) => (false, denied),
                None => (true, value),
            };
            if listed.is_empty() {
                allows = says_allowed;
            }
            for one in families.split_whitespace() {
                if allows == says_allowed {
                    listed.insert(one);
                } else {
                    listed.remove(one);
                }
            }
        }
        listed.contains(family) == allows
    }
}

/// Whether a boolean setting says yes, as systemd reads one.
pub(crate) fn yes(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "yes" | "y" | "true" | "t" | "on"
    )
}

/// The words of a value that is not empty, trimmed, as systemd splits a
/// list: at blanks, a quoted stretch one word, a backslash taking the
/// meaning from the character after it.
fn words(value: &str) -> Vec<String> {
    split(value, false)
}

/// The units a list of them names, as [`words`] splits it but for a
/// backslash, kept with the character after it, as systemd keeps a unit
/// name's escapes.
fn unit_names(value: &str) -> Vec<String> {
    split(value, true)
}

/// [`words`], a backslash kept with the character after it where
/// `escapes`.
fn split(value: &str, escapes: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut started = false;
    let mut characters = value.chars();
    while let Some(c) = characters.next() {
        match (quote, c) {
            (_, '\\') => {
                if escapes {
                    word.push('\\');
                }
                word.extend(characters.next());
                started = true;
            }
            (Some(open), c) if c == open => quote = None,
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started {
                    out.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (_, c) => {
                word.push(c);
                started = true;
            }
        }
    }
    // A value that is not empty, trimmed, ends in a word.
    out.push(word);
    out
}

/// The directories systemd reads a unit's drop-ins from, beside its own:
/// the type's, `service.d` for a `.service`, and one for each prefix of its
/// name that ends in a dash -- `a-.service.d` for `a-b.service` -- least
/// specific first.
fn drop_in_directories(name: &str, kind: &str) -> Vec<String> {
    let stem = name.trim_end_matches(&format!(".{kind}"));
    let mut out = vec![format!("{kind}.d")];
    out.extend(
        stem.match_indices('-')
            .map(|(at, _)| format!("{}-.{kind}.d", &stem[..at])),
    );
    out.push(format!("{name}.d"));
    out
}

/// Every service unit of the image as systemd loads it ([`Loaded`]): the
/// one in `/etc/systemd/system` before a package's of the same name, a
/// link -- an alias, or a unit masked -- not read; its drop-ins from both
/// directories, the one in `/etc` before a package's of the same name, read
/// in the order of their names.
pub(crate) fn services(image: &Rootfs) -> Vec<Loaded> {
    loaded(image, "service", "Service")
}

/// Every unit of the type `kind` -- `service`, `socket` -- of the image as
/// systemd loads it ([`services`]), its type's own sections those named
/// `section`.
pub(crate) fn loaded(image: &Rootfs, kind: &str, section: &str) -> Vec<Loaded> {
    let suffix = format!(".{kind}");
    let entries = image.entries();
    let text = |path: &str| match entries.get(path).map(|entry| &entry.content) {
        Some(Content::File(contents)) => Some(String::from_utf8_lossy(contents).into_owned()),
        _ => None,
    };
    // Whatever is at a name in `/etc` decides it: a link there is an alias,
    // read under the name it points at, or a unit masked, read by nobody.
    let mut units: BTreeMap<&str, &str> = BTreeMap::new();
    for directory in [WRITTEN, SHIPPED] {
        for path in entries.keys() {
            if let Some(name) = path.strip_prefix(directory)
                && !name.contains('/')
                && name.ends_with(&suffix)
            {
                units.entry(name).or_insert(path);
            }
        }
    }
    units
        .into_iter()
        .filter(|(_, path)| text(path).is_some())
        .map(|(name, path)| {
            let mut drop_ins: BTreeMap<&str, String> = BTreeMap::new();
            for directory in [SHIPPED, WRITTEN] {
                for within in drop_in_directories(name, kind) {
                    let prefix = format!("{directory}{within}/");
                    for (file, _) in entries.range(prefix.clone()..) {
                        let Some(own) = file.strip_prefix(&prefix) else {
                            break;
                        };
                        if !own.contains('/')
                            && std::path::Path::new(own)
                                .extension()
                                .is_some_and(|extension| extension == "conf")
                            && let Some(contents) = text(file)
                        {
                            drop_ins.insert(own, contents);
                        }
                    }
                }
            }
            let files: Vec<String> = text(path)
                .into_iter()
                .chain(drop_ins.into_values())
                .collect();
            let of = |name: &str| {
                Section(
                    files
                        .iter()
                        .flat_map(|contents| assignments(contents, name))
                        .collect(),
                )
            };
            Loaded {
                path: format!("/{path}"),
                unit: of("Unit"),
                service: of(section),
            }
        })
        .collect()
}

/// The assignments of the sections named `section` of a unit file or a
/// drop-in, in order: a comment and a blank line skipped, a line that ends
/// in a backslash continued on the next.
fn assignments(contents: &str, section: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut within = false;
    let mut pending = String::new();
    for line in contents.lines() {
        let line = line.trim();
        if pending.is_empty() && (line.starts_with(['#', ';']) || line.is_empty()) {
            continue;
        }
        if let Some(continued) = line.strip_suffix('\\') {
            pending.push_str(continued);
            pending.push(' ');
            continue;
        }
        let whole = std::mem::take(&mut pending) + line;
        if whole.starts_with('[') {
            // Read, never written: the section's name, between its brackets.
            within = whole
                .strip_prefix('[')
                .and_then(|name| name.strip_suffix(']'))
                == Some(section);
            continue;
        }
        if within && let Some((key, value)) = whole.split_once('=') {
            out.push((key.trim().to_owned(), value.trim().to_owned()));
        }
    }
    out
}
