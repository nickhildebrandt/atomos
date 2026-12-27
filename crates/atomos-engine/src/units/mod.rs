// SPDX-License-Identifier: Apache-2.0

//! The service units of a finished image as systemd loads them: each unit's
//! file, the machine's before a package's of the same name, and every
//! drop-in over it in the order systemd reads them, as the audit of the
//! image reads them ([`crate::audit`]).

pub(crate) mod reader;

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

/// A service unit as systemd loads it: the file that takes precedence, then
/// every drop-in over it in the order systemd reads them, the `[Unit]` and
/// the `[Service]` sections' assignments of each, a line continued with a
/// backslash joined.
pub(crate) struct Loaded {
    /// The unit's file, as the image keys it.
    pub(crate) path: String,
    /// Each assignment of its `[Unit]` sections, in order.
    pub(crate) unit: Section,
    /// Each assignment of its `[Service]` sections, in order.
    pub(crate) service: Section,
}

/// The assignments of one section of a unit, in order: the key and the value
/// as written.
#[derive(Default)]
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

    /// The words a list setting holds once every assignment is read: each
    /// value's words added, and an empty value taking back every word before
    /// it.
    pub(crate) fn listed(&self, key: &str) -> Vec<String> {
        let mut out = Vec::new();
        for value in self.assigned(key) {
            if value.trim().is_empty() {
                out.clear();
            } else {
                out.extend(words(value));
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

    /// Whether it holds a terminal (systemd.exec(5)): one named by
    /// `TTYPath=`; a terminal as its input or its output, as systemd's
    /// `tty` or as a terminal's device opened as a file (`file:`,
    /// `append:`, `truncate:`); or a terminal its program opens by an
    /// argument -- its own `--console`, as systemd's password agent does, or
    /// a terminal's device named, as a getty is given its line
    /// ([`names_a_terminal`]).
    pub(crate) fn holds_a_terminal(&self) -> bool {
        let at = |key: &str, ttys: &[&str]| {
            self.service.last(key).is_some_and(|value| {
                let value = value.trim();
                ttys.contains(&value)
                    || ["file:", "append:", "truncate:"].iter().any(|opened| {
                        value
                            .strip_prefix(opened)
                            .is_some_and(|path| path.starts_with("/dev/") && names_a_terminal(path))
                    })
            })
        };
        self.service
            .last("TTYPath")
            .is_some_and(|path| !path.trim().is_empty())
            || at("StandardInput", &["tty", "tty-force", "tty-fail"])
            || at("StandardOutput", &["tty"])
            || at("StandardError", &["tty"])
            || self.service.listed("ExecStart").iter().any(|word| {
                word == "--console" || word.starts_with("--console=") || names_a_terminal(word)
            })
    }

    /// Whether it is a session the unit builder wrote for a program whose
    /// manifest opens one on its console: one of the units it writes a
    /// session for and no other
    /// (`atomos_config::expectations::CONSOLE_SESSIONS`, which the builder
    /// refuses any other unit a session by), in the machine's own
    /// directory, opened through PAM (`PAMName=`, by which systemd
    /// authenticates nobody and asks nothing) on a virtual terminal
    /// (`TTYPath=/dev/tty<n>`) it holds as its controlling one
    /// (`StandardInput=tty-fail`). A unit of another name shaped like one is
    /// none.
    pub(crate) fn is_a_builder_s_session(&self) -> bool {
        atomos_config::expectations::CONSOLE_SESSIONS.contains(&self.name())
            && self.path.starts_with(&format!("/{WRITTEN}"))
            && self
                .service
                .last("PAMName")
                .is_some_and(|name| !name.trim().is_empty())
            && self
                .service
                .last("TTYPath")
                .and_then(|path| path.trim().strip_prefix("/dev/tty"))
                .is_some_and(|number| {
                    !number.is_empty() && number.bytes().all(|digit| digit.is_ascii_digit())
                })
            && self.service.last("StandardInput") == Some("tty-fail")
    }

    /// Its name, as systemd knows it: its file's.
    pub(crate) fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }

    /// Whether systemd starts it in a mount namespace of its own, as its
    /// `[Service]` settings say (measurement 0339): a list of paths
    /// laid out for it ([`NAMESPACED_BY_A_LIST`]), a switch that is on
    /// ([`NAMESPACED_BY_A_SWITCH`]), a system or home protected, a network
    /// of its own where its mounts are not said to be the machine's, or a
    /// root of its own -- an image, or a directory other than `/`, unless
    /// the API file systems are said not to be mounted in it. Each read as
    /// systemd 257 reads its assignments ([`Loaded::switched`]), and each
    /// measured with it, the version the images run, but for a user of the
    /// moment, which implies a strictly protected system (systemd.exec(5)),
    /// and the images a unit mounts, which no mount outside a namespace of
    /// the unit's own could hold.
    ///
    /// What is not here leaves the unit in the machine's namespace, or in
    /// one whose `/run` it may write and whose mounts the machine's reach:
    /// `ProtectProc=`, `ProcSubset=` and `MountFlags=`, which a manager of
    /// a user cannot apply and a system's may, put a unit in a namespace
    /// of that kind at most. Read as none, such a unit is told nothing of a
    /// share it reaches as it is.
    pub(crate) fn in_a_mount_namespace(&self) -> bool {
        let on = |key: &str, words: &[&str]| self.switched(key, words, false) == Some(true);
        // A switch whose default is on: on unless it is said to be off.
        let unless_off = |key: &str| self.switched(key, &[], true) != Some(false);
        let rooted = self
            .service
            .last("RootDirectory")
            .is_some_and(|root| !matches!(root.trim(), "" | "/"))
            && unless_off("MountAPIVFS");
        NAMESPACED_BY_A_LIST
            .iter()
            .any(|key| !self.service.listed(key).is_empty())
            || NAMESPACED_BY_A_SWITCH.iter().any(|key| on(key, &[]))
            || NAMESPACED_BY_A_TRISTATE
                .iter()
                .any(|key| self.switched(key, &[], true) == Some(true))
            || on("ProtectSystem", &["full", "strict"])
            || on("ProtectHome", &["read-only", "tmpfs"])
            || (on("PrivateNetwork", &[]) && unless_off("PrivateMounts"))
            || self
                .service
                .last("RootImage")
                .is_some_and(|image| !image.trim().is_empty())
            || rooted
    }

    /// A switch's value as systemd 257 reads its assignments in order
    /// (measurement 0339): on for a yes or one of `words`, off for a no,
    /// and a value it cannot parse -- an empty one among them -- ignored
    /// with a warning, the assignment before it standing; but where the
    /// switch has a default of its own, `tristate`, an empty value takes
    /// it back to that default. None where nothing stands.
    fn switched(&self, key: &str, words: &[&str], tristate: bool) -> Option<bool> {
        let mut value = None;
        for said in self.service.assigned(key) {
            let said = said.trim();
            if yes(said) || words.contains(&said) {
                value = Some(true);
            } else if no(said) {
                value = Some(false);
            } else if tristate && said.is_empty() {
                value = None;
            }
        }
        value
    }
}

/// The settings of a list of paths that give a unit a mount namespace of
/// its own where they list one ([`Loaded::in_a_mount_namespace`]): the
/// paths opened, closed or hidden, those bound in or given a file system of
/// their own, and the images mounted.
const NAMESPACED_BY_A_LIST: &[&str] = &[
    "ReadWritePaths",
    "ReadOnlyPaths",
    "InaccessiblePaths",
    "ExecPaths",
    "NoExecPaths",
    "BindPaths",
    "BindReadOnlyPaths",
    "TemporaryFileSystem",
    "MountImages",
    "ExtensionImages",
    "ExtensionDirectories",
];

/// The switches that give a unit a mount namespace of its own where they
/// are on ([`Loaded::in_a_mount_namespace`]).
const NAMESPACED_BY_A_SWITCH: &[&str] = &[
    "PrivateTmp",
    "PrivateDevices",
    "PrivateIPC",
    "PrivatePIDs",
    "ProtectKernelTunables",
    "ProtectKernelModules",
    "ProtectKernelLogs",
    "ProtectControlGroups",
    "DynamicUser",
];

/// The switches with a default of their own that give a unit a mount
/// namespace of its own where they are on ([`Loaded::in_a_mount_namespace`]):
/// an empty value takes them back to it ([`Loaded::switched`]).
const NAMESPACED_BY_A_TRISTATE: &[&str] = &["PrivateMounts", "MountAPIVFS"];

/// Whether a boolean setting says yes, as systemd reads one.
pub(crate) fn yes(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "yes" | "y" | "true" | "t" | "on"
    )
}

/// Whether a boolean setting says no, as systemd reads one.
fn no(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "0" | "no" | "n" | "false" | "f" | "off"
    )
}

/// Whether `word` names a terminal's device (devices.txt of the kernel's
/// documentation): the console, a virtual terminal, a serial line or a
/// hypervisor's console -- by its path under `/dev/`, or by the name a
/// getty is given its line by (`ttyS0`, `tty1`, `hvc0`, `console`).
fn names_a_terminal(word: &str) -> bool {
    let numbered = |name: &str, prefix: &str| {
        name.strip_prefix(prefix)
            .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
    };
    match word.strip_prefix("/dev/") {
        Some(device) => {
            device == "console" || device.starts_with("tty") || device.starts_with("hvc")
        }
        None => {
            word == "console"
                || ["tty", "ttyS", "ttyAMA", "ttyUSB", "hvc"]
                    .iter()
                    .any(|prefix| numbered(word, prefix))
        }
    }
}

/// The words of a value that is not empty, trimmed, as systemd splits a
/// list: at blanks, a quoted stretch one word, a backslash taking the
/// meaning from the character after it.
fn words(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut started = false;
    let mut characters = value.chars();
    while let Some(c) = characters.next() {
        match (quote, c) {
            (_, '\\') => {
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
/// the type's, `service.d`, and one for each prefix of its name that ends
/// in a dash -- `a-.service.d` for `a-b.service` -- least specific first.
fn drop_in_directories(name: &str) -> Vec<String> {
    let stem = name.trim_end_matches(".service");
    let mut out = vec!["service.d".to_owned()];
    out.extend(
        stem.match_indices('-')
            .map(|(at, _)| format!("{}-.service.d", &stem[..at])),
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
                && name.ends_with(".service")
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
                for within in drop_in_directories(name) {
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
                service: of("Service"),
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

#[cfg(test)]
mod tests {
    use super::{Loaded, Section};

    /// A service of `settings`, each `key=value`, in order.
    fn service(settings: &[&str]) -> Loaded {
        Loaded {
            path: "/usr/lib/systemd/system/atomos-a.service".to_owned(),
            unit: Section::default(),
            service: Section(
                settings
                    .iter()
                    .map(|setting| {
                        let (key, value) = setting.split_once('=').unwrap_or((setting, ""));
                        (key.to_owned(), value.to_owned())
                    })
                    .collect(),
            ),
        }
    }

    /// Verifies: REQ-CI-620. Technique: decision-table. Oracle: specification.
    /// Each row's answer is systemd 257's, measured (measurement 0339), but
    /// for two kinds. Derived from systemd.exec(5), not measured:
    /// `DynamicUser=` (which a manager of a user refuses), `RootImage=`,
    /// `MountImages=`, `ExtensionImages=` and `ExtensionDirectories=` (each
    /// a mount in the unit's namespace). Read as none on the safe side:
    /// `ProtectProc=`, `ProcSubset=` and `MountFlags=`, which a manager of
    /// a user cannot apply.
    #[test]
    fn a_unit_is_in_a_mount_namespace_exactly_where_systemd_puts_it_in_one() {
        let rows: &[(&[&str], bool)] = &[
            (&[], false),
            (
                &["ExecStart=/usr/bin/true", "User=a", "NoNewPrivileges=yes"],
                false,
            ),
            (&["ProtectSystem=yes"], true),
            (&["ProtectSystem=true"], true),
            (&["ProtectSystem=full"], true),
            (&["ProtectSystem=strict"], true),
            (&["ProtectSystem=no"], false),
            (&["ProtectSystem=strict", "ProtectSystem=no"], false),
            (&["ProtectHome=yes"], true),
            (&["ProtectHome=read-only"], true),
            (&["ProtectHome=tmpfs"], true),
            (&["ProtectHome=no"], false),
            (&["PrivateTmp=yes"], true),
            (&["PrivateTmp=no"], false),
            (&["PrivateDevices=yes"], true),
            (&["PrivateMounts=yes"], true),
            (&["PrivateMounts=no"], false),
            (&["PrivateIPC=yes"], true),
            (&["PrivatePIDs=yes"], true),
            (&["ProtectKernelTunables=yes"], true),
            (&["ProtectKernelModules=yes"], true),
            (&["ProtectKernelLogs=yes"], true),
            (&["ProtectControlGroups=yes"], true),
            (&["ProtectControlGroups=no"], false),
            (&["MountAPIVFS=yes"], true),
            (&["MountAPIVFS=no"], false),
            (&["DynamicUser=yes"], true),
            (&["PrivateNetwork=yes"], true),
            (&["PrivateNetwork=yes", "PrivateMounts=no"], false),
            (
                &["PrivateNetwork=yes", "PrivateMounts=no", "PrivateMounts="],
                true,
            ),
            (&["PrivateNetwork=no"], false),
            (&["ProtectSystem=yes", "PrivateMounts=no"], true),
            (&["ReadWritePaths=-/run/atomos-measurement"], true),
            (&["ReadWritePaths=/tmp", "ReadWritePaths="], false),
            (&["ReadOnlyPaths=/tmp"], true),
            (&["InaccessiblePaths=-/nonexistent"], true),
            (&["ExecPaths=/usr"], true),
            (&["NoExecPaths=/tmp"], true),
            (&["BindPaths=-/nonexistent:/mnt"], true),
            (&["BindReadOnlyPaths=/tmp:/mnt"], true),
            (&["TemporaryFileSystem=/mnt"], true),
            (&["MountImages=/a.raw:/mnt"], true),
            (&["ExtensionImages=/a.raw"], true),
            (&["ExtensionDirectories=/srv/a"], true),
            (&["RootImage=/a.raw"], true),
            (&["RootImage="], false),
            (&["RootDirectory=/srv/root"], true),
            (&["RootDirectory=/srv/root", "MountAPIVFS=no"], false),
            (
                &["RootDirectory=/srv/root", "MountAPIVFS=no", "MountAPIVFS="],
                true,
            ),
            (&["RootDirectory=/"], false),
            (&["PrivateUsers=yes"], false),
            (&["ProtectProc=invisible"], false),
            (&["ProcSubset=pid"], false),
            (&["ProtectHostname=yes"], false),
            (&["ProtectClock=yes"], false),
            (&["MountFlags=private"], false),
            (&["RuntimeDirectory=a", "StateDirectory=a"], false),
            (
                &["LoadCredential=h:/etc/hostname", "SetCredential=a:b"],
                false,
            ),
            (
                &[
                    "RestrictNamespaces=yes",
                    "MemoryDenyWriteExecute=yes",
                    "SystemCallFilter=@system-service",
                    "LockPersonality=yes",
                    "RestrictSUIDSGID=yes",
                    "RemoveIPC=yes",
                    "KeyringMode=private",
                ],
                false,
            ),
        ];
        for (settings, namespaced) in rows {
            assert_eq!(
                service(settings).in_a_mount_namespace(),
                *namespaced,
                "{settings:?}"
            );
        }
    }

    /// Verifies: REQ-CI-620. Technique: decision-table. Oracle: specification.
    /// What takes a setting back, each row systemd 257's, measured in unit
    /// files and their drop-ins (measurement 0339, section 1b).
    #[test]
    fn a_value_systemd_cannot_parse_is_ignored_and_an_empty_one_takes_back_what_it_may() {
        let rows: &[(&[&str], bool)] = &[
            // A value systemd cannot parse, the empty one among them, is
            // ignored: the assignment before it stands.
            (&["ProtectSystem=strict", "ProtectSystem="], true),
            (&["ProtectHome=yes", "ProtectHome="], true),
            (&["PrivateTmp=yes", "PrivateTmp="], true),
            (&["PrivateTmp=yes", "PrivateTmp=maybe"], true),
            (&["PrivateDevices=yes", "PrivateDevices="], true),
            (&["PrivateIPC=yes", "PrivateIPC="], true),
            (&["PrivatePIDs=yes", "PrivatePIDs="], true),
            (
                &["ProtectKernelTunables=yes", "ProtectKernelTunables="],
                true,
            ),
            (&["ProtectKernelModules=yes", "ProtectKernelModules="], true),
            (&["ProtectKernelLogs=yes", "ProtectKernelLogs="], true),
            (&["ProtectControlGroups=yes", "ProtectControlGroups="], true),
            (&["PrivateNetwork=yes", "PrivateNetwork="], true),
            // A switch with a default of its own goes back to it.
            (&["PrivateMounts=yes", "PrivateMounts="], false),
            (&["MountAPIVFS=yes", "MountAPIVFS="], false),
            (&["BindPaths=/tmp:/mnt", "BindPaths="], false),
            (&["TemporaryFileSystem=/mnt", "TemporaryFileSystem="], false),
            (&["RootDirectory=/srv/root", "RootDirectory="], false),
        ];
        for (settings, namespaced) in rows {
            assert_eq!(
                service(settings).in_a_mount_namespace(),
                *namespaced,
                "{settings:?}"
            );
        }
    }
}
