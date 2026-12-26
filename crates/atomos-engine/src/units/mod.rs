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
    /// (`TTYPath=/dev/tty<n>`) -- either held as its controlling one
    /// (`StandardInput=tty-fail`), a program that draws in text, or held for
    /// it by its console's holder, which a compositor's session is bound to
    /// (`BindsTo=<unit>-console.service`, decision 0293, rule 2), the
    /// compositor holding no terminal. A unit of another name shaped like
    /// one is none.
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
            && (self.service.last("StandardInput") == Some("tty-fail") || self.held_for_it())
    }

    /// Whether its console is held for it by its holder: a unit bound to
    /// `<its name>-console.service` that holds no terminal as its own input.
    fn held_for_it(&self) -> bool {
        let holder = self.name().replace(".service", "-console.service");
        self.unit.listed("BindsTo").contains(&holder)
            && !self
                .service
                .last("StandardInput")
                .is_some_and(|input| input.trim().starts_with("tty"))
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
/// the type's, `service.d` for a service, and one for each prefix of its
/// name that ends in a dash -- `a-.service.d` for `a-b.service` -- least
/// specific first; `kind` is the unit's type, `service` or `socket`.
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

/// Every unit of the type `kind` of the image as systemd loads it, as
/// [`services`] reads a service, the assignments of its section `own` in
/// [`Loaded::service`]: a socket's `[Socket]`.
pub(crate) fn loaded(image: &Rootfs, kind: &str, own: &str) -> Vec<Loaded> {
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
                        .flat_map(|contents| {
                            atomos_modulekit::unit_file::assignments(contents, name)
                        })
                        .collect(),
                )
            };
            Loaded {
                path: format!("/{path}"),
                unit: of("Unit"),
                service: of(own),
            }
        })
        .collect()
}

/// How many connections a socket accepts at once where it says none:
/// systemd's default `MaxConnections=` (systemd.socket(5)).
const CONNECTIONS_BY_DEFAULT: u64 = 64;

/// Each service of the image's workload -- its `Slice=` the workload's, or
/// a slice beneath it -- with the most tasks its files let it hold
/// (decision 0152 §4): its `TasksMax=` where that is a number, times, for a
/// template, the instances that may run at once -- as many as the
/// `MaxConnections=` of a socket of its name that accepts, systemd's 64
/// where it says none, or else as many as the image starts by name; none
/// for a unit whose ceiling is no number, `infinity` or a share of the
/// machine's, or which says none: it shares what the others leave. A
/// template the image never starts runs nothing, and is not among them.
pub(crate) fn workload_tasking(image: &Rootfs) -> Vec<atomos_config::requirements::Tasking> {
    let sockets: BTreeMap<String, Loaded> = loaded(image, "socket", "Socket")
        .into_iter()
        .map(|socket| (socket.name().to_owned(), socket))
        .collect();
    let started: Vec<String> = image
        .entries()
        .keys()
        .filter(|path| path.starts_with(WRITTEN) || path.starts_with(SHIPPED))
        .filter_map(|path| path.rsplit('/').next().map(str::to_owned))
        .collect();
    services(image)
        .iter()
        .filter(|unit| {
            unit.service.last("Slice").is_some_and(|slice| {
                slice
                    .strip_suffix(".slice")
                    .is_some_and(|name| name == "workload" || name.starts_with("workload-"))
            })
        })
        .filter_map(|unit| {
            let name = unit.name();
            let instances = match name.strip_suffix("@.service") {
                None => 1,
                Some(stem) => match sockets.get(&format!("{stem}.socket")) {
                    Some(socket) if socket.service.last("Accept").is_some_and(yes) => socket
                        .service
                        .last("MaxConnections")
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(CONNECTIONS_BY_DEFAULT),
                    _ => {
                        let begins = format!("{stem}@");
                        let named: BTreeSet<&str> = started
                            .iter()
                            .filter(|file| {
                                file.starts_with(&begins)
                                    && file.ends_with(".service")
                                    && file.len() > begins.len() + ".service".len()
                            })
                            .map(String::as_str)
                            .collect();
                        u64::try_from(named.len()).unwrap_or(u64::MAX)
                    }
                },
            };
            (instances > 0).then(|| atomos_config::requirements::Tasking {
                unit: name.to_owned(),
                most: unit
                    .service
                    .last("TasksMax")
                    .and_then(|value| value.parse::<u64>().ok())
                    .map(|tasks| tasks.saturating_mul(instances)),
            })
        })
        .collect()
}

/// Each service of the image whose `TasksMax=` is a number below the tasks
/// its start holds before its program runs, as its settings say
/// ([`atomos_config::layers::start_tasks`]): the start fails at every
/// attempt, whatever slice it is in.
pub(crate) fn below_their_start(image: &Rootfs) -> Vec<atomos_config::requirements::Starting> {
    services(image)
        .iter()
        .filter_map(|unit| {
            let most = unit.service.last("TasksMax")?.parse::<u64>().ok()?;
            let start =
                atomos_config::layers::start_tasks(|key| unit.service.last(key).map(str::to_owned));
            (most < start).then(|| atomos_config::requirements::Starting {
                unit: unit.name().to_owned(),
                most,
                start,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_config::requirements::Tasking;
    use atomos_modulekit::rootfs::{Entry, Rootfs};

    use super::{Loaded, Section, workload_tasking};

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

    /// Verifies: REQ-BOOT-212. Technique: partition. Oracle: specification.
    #[test]
    fn the_workload_s_units_are_counted_by_their_ceilings_and_their_instances() {
        // A unit of the workload and one beneath it; a template behind a
        // socket that accepts, its connections said or systemd's 64; a
        // template the image starts twice by name, and one it never starts;
        // a packaged unit its drop-in puts in the workload; ceilings that
        // are no number -- none, `infinity`, a share -- named as declaring
        // none; units of the base and of a slice whose name only begins
        // alike, not counted (systemd.resource-control(5), systemd.socket(5)).
        let mut image = Rootfs::new();
        let systemd = "/usr/lib/systemd/system";
        let written = "/etc/systemd/system";
        for (path, contents) in [
            (
                format!("{systemd}/a.service"),
                "[Service]\nSlice=workload.slice\nTasksMax=4\n",
            ),
            (
                format!("{systemd}/b.service"),
                "[Service]\nSlice=workload-pods.slice\nTasksMax=6\n",
            ),
            (
                format!("{systemd}/feed@.service"),
                "[Service]\nSlice=workload.slice\nTasksMax=1\n",
            ),
            (
                format!("{systemd}/feed.socket"),
                "[Socket]\nAccept=yes\nMaxConnections=32\n",
            ),
            (
                format!("{systemd}/each@.service"),
                "[Service]\nSlice=workload.slice\nTasksMax=2\n",
            ),
            (format!("{systemd}/each.socket"), "[Socket]\nAccept=yes\n"),
            (
                format!("{systemd}/two@.service"),
                "[Service]\nSlice=workload.slice\nTasksMax=4\n",
            ),
            (
                format!("{systemd}/never@.service"),
                "[Service]\nSlice=workload.slice\nTasksMax=9\n",
            ),
            (
                format!("{systemd}/bluetooth.service"),
                "[Service]\nExecStart=/usr/bin/true\n",
            ),
            (
                format!("{written}/bluetooth.service.d/50-atomos.conf"),
                "[Service]\nSlice=workload.slice\nTasksMax=1\n",
            ),
            (
                format!("{systemd}/web.service"),
                "[Service]\nSlice=workload.slice\n",
            ),
            (
                format!("{systemd}/open.service"),
                "[Service]\nSlice=workload.slice\nTasksMax=infinity\n",
            ),
            (
                format!("{systemd}/share.service"),
                "[Service]\nSlice=workload.slice\nTasksMax=15%\n",
            ),
            (
                format!("{systemd}/agent.service"),
                "[Service]\nSlice=base-agent.slice\nTasksMax=8\n",
            ),
            (
                format!("{systemd}/alike.service"),
                "[Service]\nSlice=workloads.slice\nTasksMax=8\n",
            ),
        ] {
            image
                .put(&path, Entry::file(contents, 0o644))
                .expect("a unit's path");
        }
        for instance in ["two@mdns.service", "two@ssdp.service"] {
            image
                .link(
                    &format!("{written}/multi-user.target.wants/{instance}"),
                    &format!("{systemd}/two@.service"),
                )
                .expect("a link");
        }
        let unit = |unit: &str, most: Option<u64>| Tasking {
            unit: unit.to_owned(),
            most,
        };
        assert_eq!(
            workload_tasking(&image),
            [
                unit("a.service", Some(4)),
                unit("b.service", Some(6)),
                unit("bluetooth.service", Some(1)),
                unit("each@.service", Some(128)),
                unit("feed@.service", Some(32)),
                unit("open.service", None),
                unit("share.service", None),
                unit("two@.service", Some(8)),
                unit("web.service", None),
            ]
        );
    }

    /// Verifies: REQ-BOOT-215. Technique: partition. Oracle: specification.
    #[test]
    fn a_unit_whose_ceiling_is_below_its_start_is_found_in_any_slice() {
        // bluetoothd's one task with its state directory -- the start that
        // failed with EAGAIN at systemd's `(sd-mkuserns)` --, found
        // whatever its slice; the same with room for the helper, a ceiling
        // of one with nothing forked for it, a PAM session beside a
        // runtime directory, and ceilings that are no number.
        use atomos_config::requirements::Starting;
        let mut image = Rootfs::new();
        let systemd = "/usr/lib/systemd/system";
        let written = "/etc/systemd/system";
        for (path, contents) in [
            (
                format!("{systemd}/bluetooth.service"),
                "[Service]\nExecStart=/usr/libexec/bluetooth/bluetoothd\n",
            ),
            (
                format!("{written}/bluetooth.service.d/90-atomos-hardening.conf"),
                "[Service]\nSlice=workload.slice\nStateDirectory=bluetooth\nTasksMax=1\n",
            ),
            (
                format!("{systemd}/helped.service"),
                "[Service]\nSlice=workload.slice\nStateDirectory=helped\nTasksMax=2\n",
            ),
            (
                format!("{systemd}/feed@.service"),
                "[Service]\nSlice=workload.slice\nPrivateNetwork=yes\nTasksMax=1\n",
            ),
            (
                format!("{systemd}/agent.service"),
                "[Service]\nSlice=base-agent.slice\nPrivateUsers=self\nTasksMax=1\n",
            ),
            (
                format!("{systemd}/emptied.service"),
                "[Service]\nStateDirectory=a\nStateDirectory=\nTasksMax=1\n",
            ),
            (
                format!("{systemd}/session.service"),
                "[Service]\nPAMName=login\nRuntimeDirectory=s\nTasksMax=2\n",
            ),
            (
                format!("{systemd}/open.service"),
                "[Service]\nStateDirectory=open\nTasksMax=infinity\n",
            ),
        ] {
            image
                .put(&path, Entry::file(contents, 0o644))
                .expect("a unit's path");
        }
        let starting = |unit: &str, most: u64, start: u64| Starting {
            unit: unit.to_owned(),
            most,
            start,
        };
        assert_eq!(
            super::below_their_start(&image),
            [
                starting("agent.service", 1, 2),
                starting("bluetooth.service", 1, 2),
                starting("session.service", 2, 3),
            ]
        );
    }
}
