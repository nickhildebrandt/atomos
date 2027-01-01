// SPDX-License-Identifier: Apache-2.0

//! The service units of a finished image as systemd loads them: each unit's
//! file, the machine's before a package's of the same name, and every
//! drop-in over it in the order systemd reads them, as the audit of the
//! image reads them ([`crate::audit`]).

pub(crate) mod needed;
pub(crate) mod reader;
pub(crate) mod started;
pub(crate) mod waited;

use std::collections::{BTreeMap, BTreeSet};

use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_unit_file::Statement;
use atomos_unit_file::specifier::{UNKNOWN, Unit, specified};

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

/// One of systemd's two managers: the machine's, PID 1, and the one it
/// starts for each person (`user@.service`). Each reads its units and its
/// configuration from directories of its own (systemd.unit(5),
/// systemd-system.conf(5)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Manager {
    /// The machine's.
    System,
    /// A person's.
    User,
}

impl Manager {
    /// Both, the machine's first.
    pub(crate) const BOTH: [Self; 2] = [Self::System, Self::User];

    /// The directories of an image it reads units from, the one that takes
    /// precedence first (systemd.unit(5), "Unit File Load Path"; those under
    /// `/run` and a person's home are a running machine's, never an
    /// image's): together, `atomos_objects::UNIT_DIRECTORIES`.
    pub(crate) fn directories(self) -> &'static [&'static str] {
        match self {
            Self::System => &[
                "etc/systemd/system.control/",
                WRITTEN,
                "etc/systemd/system.attached/",
                "usr/local/lib/systemd/system/",
                SHIPPED,
                "lib/systemd/system/",
            ],
            Self::User => &[
                "etc/xdg/systemd/user/",
                "etc/systemd/user/",
                "usr/local/share/systemd/user/",
                "usr/share/systemd/user/",
                "usr/local/lib/systemd/user/",
                "usr/lib/systemd/user/",
            ],
        }
    }

    /// The name of its configuration file: `system.conf`, `user.conf`.
    fn configuration(self) -> &'static str {
        match self {
            Self::System => "system.conf",
            Self::User => "user.conf",
        }
    }
}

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

/// The assignments of one section of a unit, in order.
#[derive(Clone, Default)]
pub(crate) struct Section(Vec<Line>);

/// One assignment of a unit, a drop-in or a manager's configuration: the
/// file it is in, as the image keys it, and its key and its value as
/// written -- what a finding names as the line that says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Line {
    /// The file, `/` and its path.
    pub(crate) file: String,
    /// The key.
    pub(crate) key: String,
    /// The value.
    pub(crate) value: String,
}

impl std::fmt::Display for Line {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}={} in {}", self.key, self.value, self.file)
    }
}

impl Section {
    /// Every assignment of `key`, in order.
    fn lines<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a Line> {
        self.0.iter().filter(move |line| line.key == key)
    }

    /// Every value assigned `key`, in order, the empty one included -- which
    /// takes back what was assigned before it.
    pub(crate) fn assigned<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> {
        self.lines(key).map(|line| line.value.as_str())
    }

    /// The last assignment of `key` whose value `read` reads, as systemd
    /// keeps the last value it can read and ignores one it cannot.
    fn last_read<'a, T>(
        &'a self,
        key: &'a str,
        read: impl Fn(&str) -> Option<T>,
    ) -> Option<(T, &'a Line)> {
        self.lines(key)
            .filter_map(|line| Some((read(&line.value)?, line)))
            .last()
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
        for Line { key, value, .. } in &self.0 {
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
        atomos_config::expectations::console_session(self.name()).is_some()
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
        self.unit.dependencies("BindsTo").contains(&holder)
            && !self
                .service
                .last("StandardInput")
                .is_some_and(|input| input.trim().starts_with("tty"))
    }

    /// Its name, as systemd knows it: its file's.
    pub(crate) fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }

    /// The program of each of its `ExecStart=` commands, in order, as
    /// systemd reads them: an empty assignment drops every command before
    /// it, and a command systemd does not read as written names none.
    pub(crate) fn started_programs(&self) -> Vec<String> {
        let unit = reader::unit_of(&self.path, &self.path);
        let mut programs = Vec::new();
        for value in self.service.assigned("ExecStart") {
            if value.trim().is_empty() {
                programs.clear();
            } else if let Ok(commands) = atomos_unit_file::command::commands(value.trim(), &unit) {
                programs.extend(
                    commands
                        .into_iter()
                        .filter_map(|command| command.words.into_iter().next()),
                );
            }
        }
        programs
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

/// The connection systemd hands a service as a standard stream: the
/// socket that started it, or a descriptor of its socket units by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Connection {
    /// `socket`.
    Socket,
    /// `fd:<name>`, and `fd`, which names the stream's own (`stdin`,
    /// `stdout`, `stderr`).
    Named(String),
}

/// Where a service's standard input comes from, as systemd.exec(5) names
/// the values of `StandardInput=`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Input {
    /// Nothing an output can be taken from: `null`, and `data`, the text
    /// the unit carries.
    Nothing,
    /// The service's terminal: `tty`, `tty-force` and `tty-fail`.
    Terminal,
    /// A connection systemd hands it: `socket`, `fd` and `fd:<name>`.
    Connection(Connection),
    /// A file, by its absolute path: `file:`.
    File(String),
}

impl Input {
    /// The input a value of `StandardInput=` of `unit` names, where it
    /// names one.
    fn said(value: &str, unit: &Unit) -> Option<Self> {
        Some(match value {
            "null" | "data" => Self::Nothing,
            "tty" | "tty-force" | "tty-fail" => Self::Terminal,
            "socket" => Self::Connection(Connection::Socket),
            "fd" => Self::Connection(Connection::Named("stdin".to_owned())),
            _ => match value.split_once(':')? {
                ("fd", name) if !name.is_empty() => {
                    Self::Connection(Connection::Named(name.to_owned()))
                }
                ("file", path) => Self::File(a_path(path, unit)?),
                _ => return None,
            },
        })
    }

    /// Whether systemd leaves an output that inherits from it as it is,
    /// a stream both ways: a terminal or a connection (systemd's
    /// `service_fix_stdio`).
    fn both_ways(&self) -> bool {
        matches!(self, Self::Terminal | Self::Connection(_))
    }
}

/// Where a service's standard output or standard error leads, as
/// systemd.exec(5) names the values of `StandardOutput=` and
/// `StandardError=`, once an `inherit` is followed ([`Said::Inherit`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Output {
    /// The journal, a copy beside it in the kernel's log buffer or on the
    /// console or not: `journal`, `kmsg`, their `+console` forms, and
    /// `syslog`, which systemd reads as `journal`.
    Journal,
    /// The service's terminal: `tty`.
    Terminal,
    /// A connection systemd hands it: `socket`, `fd` and `fd:<name>`.
    Connection(Connection),
    /// Nowhere: `null`.
    Nowhere,
    /// A file, by its absolute path: `file:`, `append:` and `truncate:`.
    File(String),
}

impl Output {
    /// The output that is the stream `input` is, the same terminal,
    /// connection or file: where output that inherits from it leads.
    fn of(input: &Input) -> Option<Self> {
        match input {
            Input::Terminal => Some(Self::Terminal),
            Input::Connection(connection) => Some(Self::Connection(connection.clone())),
            Input::File(path) => Some(Self::File(path.clone())),
            Input::Nothing => None,
        }
    }
}

/// A value of `StandardOutput=` or `StandardError=`: where it leads, or
/// that it leads where the stream it is taken from does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Said {
    /// Where it leads.
    Leads(Output),
    /// `inherit`: where standard input leads, for standard output; where
    /// standard output leads, for standard error.
    Inherit,
}

impl Said {
    /// What a value of `StandardOutput=` or `StandardError=` says, where it
    /// says something; `own`, the name `fd` alone names (`stdout`,
    /// `stderr`); `unit` the unit it is of, whose specifiers a file's
    /// path resolves, or none for the manager's defaults, which name
    /// neither a connection nor a file (systemd-system.conf(5)).
    fn of(value: &str, own: &str, unit: Option<&Unit>) -> Option<Self> {
        let output = match value {
            "inherit" => return Some(Self::Inherit),
            "null" => Output::Nowhere,
            "tty" => Output::Terminal,
            "journal" | "journal+console" | "kmsg" | "kmsg+console" | "syslog"
            | "syslog+console" => Output::Journal,
            "socket" => Output::Connection(Connection::Socket),
            "fd" => Output::Connection(Connection::Named(own.to_owned())),
            _ => match value.split_once(':')? {
                ("fd", name) if !name.is_empty() => {
                    Output::Connection(Connection::Named(name.to_owned()))
                }
                ("file" | "append" | "truncate", path) => Output::File(a_path(path, unit?)?),
                _ => return None,
            },
        };
        let unrestricted = matches!(output, Output::Connection(_) | Output::File(_));
        (unit.is_some() || !unrestricted).then_some(Self::Leads(output))
    }
}

/// The specifiers that stand for a directory of the manager's, an absolute
/// path for either manager -- the runtime, state, cache, logs,
/// configuration and home directories -- though the image determines them
/// for the machine's alone (systemd.unit(5), "Specifiers").
const DIRECTORIES: [char; 6] = ['t', 'S', 'C', 'L', 'E', 'h'];

/// The file `path` of a `file:`, `append:` or `truncate:` value of `unit`
/// names, as systemd reads it (`config_parse_exec_input`,
/// `config_parse_exec_output`): its specifiers resolved, and only then held
/// to be absolute -- `None` where systemd ignores the value, a specifier
/// it does not know or a relative path. Said resolved where the image
/// determines every specifier of it, and as written where only the machine
/// does, a person's `%L` among them.
fn a_path(path: &str, unit: &Unit) -> Option<String> {
    let resolved = specified(path, |letter| unit.specifier(letter)).ok()?;
    let a_directory = path
        .strip_prefix('%')
        .and_then(|rest| rest.chars().next())
        .is_some_and(|specifier| DIRECTORIES.contains(&specifier));
    if !resolved.starts_with('/') && !a_directory {
        return None;
    }
    Some(if resolved.contains(UNKNOWN) {
        path.to_owned()
    } else {
        resolved
    })
}

/// What a manager gives the standard output and the standard error of a
/// service that leaves them to it (systemd-system.conf(5)):
/// `DefaultStandardOutput=`, `journal` unless it says otherwise, and
/// `DefaultStandardError=`, `inherit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Defaults {
    /// Whose defaults they are.
    pub(crate) manager: Manager,
    /// `DefaultStandardOutput=`, and the line that says it where one does.
    pub(crate) output: (Said, Option<Line>),
    /// `DefaultStandardError=`, and the line that says it where one does.
    pub(crate) error: (Said, Option<Line>),
}

/// Where a manager's configuration is read, the machine's before a
/// package's, as for its units: its file (`system.conf`, `user.conf`), the
/// first found, then every drop-in of its `.d` directory, the one that
/// takes precedence of a name before the others of that name, in the
/// order of their names (systemd-system.conf(5), "Configuration
/// Directories and Precedence").
const CONFIGURED: [&str; 3] = ["etc/systemd/", "usr/local/lib/systemd/", "usr/lib/systemd/"];

/// The [`Defaults`] of `manager` in `image`: each the last value of its
/// setting in its `[Manager]` sections that names a lead, as systemd
/// ignores one that does not.
pub(crate) fn defaults(image: &Rootfs, manager: Manager) -> Defaults {
    let file = manager.configuration();
    let entries = image.entries();
    let text = |path: &str| match entries.get(path).map(|entry| &entry.content) {
        Some(Content::File(contents)) => Some(String::from_utf8_lossy(contents).into_owned()),
        _ => None,
    };
    let main = CONFIGURED.iter().find_map(|directory| {
        let path = format!("{directory}{file}");
        text(&path).map(|contents| (path, contents))
    });
    let mut drop_ins: BTreeMap<&str, (&str, String)> = BTreeMap::new();
    for directory in CONFIGURED {
        let prefix = format!("{directory}{file}.d/");
        for (path, _) in entries.range(prefix.clone()..) {
            let Some(own) = path.strip_prefix(&prefix) else {
                break;
            };
            if !own.contains('/')
                && std::path::Path::new(own)
                    .extension()
                    .is_some_and(|extension| extension == "conf")
                && !drop_ins.contains_key(own)
                && let Some(contents) = text(path)
            {
                drop_ins.insert(own, (path, contents));
            }
        }
    }
    let files = main.into_iter().chain(
        drop_ins
            .into_values()
            .map(|(path, contents)| (path.to_owned(), contents)),
    );
    let section = Section(
        files
            .flat_map(|(path, contents)| lines_of(&path, &contents, "Manager", Read::After))
            .collect(),
    );
    let last = |key: &str, own: &str, unset: Said| {
        section
            .last_read(key, |value| Said::of(value, own, None))
            .map_or((unset, None), |(said, line)| (said, Some(line.clone())))
    };
    Defaults {
        manager,
        output: last(
            "DefaultStandardOutput",
            "stdout",
            Said::Leads(Output::Journal),
        ),
        error: last("DefaultStandardError", "stderr", Said::Inherit),
    }
}

/// Where a service's three standard streams lead once systemd has read
/// its unit and its manager's [`Defaults`] (systemd.exec(5)), every
/// `inherit` followed to what it is taken from, and the lines that lead
/// each output there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Streams {
    /// Its standard input.
    pub(crate) input: Input,
    /// Its standard output.
    pub(crate) output: Output,
    /// Its standard error.
    pub(crate) error: Output,
    /// The lines that lead its standard output where it leads, in the
    /// order they are followed: none where nothing the image holds says
    /// it, systemd's own default.
    pub(crate) output_by: Vec<Line>,
    /// The lines that lead its standard error where it leads, as for its
    /// output.
    pub(crate) error_by: Vec<Line>,
}

impl Loaded {
    /// Where its standard streams lead, `defaults` its manager's: each the
    /// last value of its setting that names a lead, as systemd ignores one
    /// that does not; an output unsaid is `inherit`. As systemd loads the
    /// unit (`service_fix_stdio`), an input that is not a stream both ways
    /// gives an output that inherits the manager's default, and errors
    /// that inherit beside it the manager's default for errors. As it
    /// starts the service (`setup_output`), output that still inherits is
    /// what the input is -- from nothing, `/dev/null` for the machine's
    /// manager and the person's manager's own output for a person's -- and
    /// errors that inherit are where the output leads.
    pub(crate) fn streams(&self, defaults: &Defaults) -> Streams {
        let unit = reader::unit_of(&self.path, &self.path);
        let (input, input_by) = self
            .service
            .last_read("StandardInput", |value| Input::said(value, &unit))
            .map_or((Input::Nothing, None), |(input, line)| {
                (input, Some(line.clone()))
            });
        let said = |key: &str, own: &str| {
            self.service
                .last_read(key, |value| Said::of(value, own, Some(&unit)))
                .map_or((Said::Inherit, Vec::new()), |(said, line)| {
                    (said, vec![line.clone()])
                })
        };
        let ((mut output, mut output_by), (mut error, mut error_by)) = (
            said("StandardOutput", "stdout"),
            said("StandardError", "stderr"),
        );
        if !input.both_ways() {
            if (&output, &error) == (&Said::Inherit, &Said::Inherit) {
                error = defaults.error.0.clone();
                error_by.extend(defaults.error.1.clone());
            }
            if output == Said::Inherit {
                output = defaults.output.0.clone();
                output_by.extend(defaults.output.1.clone());
            }
        }
        let output = match output {
            Said::Leads(output) => output,
            Said::Inherit => match Output::of(&input) {
                Some(output) => {
                    output_by.extend(input_by);
                    output
                }
                None => match defaults.manager {
                    Manager::System => Output::Nowhere,
                    Manager::User => Output::Journal,
                },
            },
        };
        let error = match error {
            Said::Leads(error) => error,
            Said::Inherit => {
                error_by.extend(output_by.iter().cloned());
                output.clone()
            }
        };
        Streams {
            input,
            output,
            error,
            output_by,
            error_by,
        }
    }
}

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
/// name's escapes; none of an empty value, which takes nothing back: a
/// dependency is only ever added (systemd.unit(5)).
fn unit_names(value: &str) -> Vec<String> {
    if value.trim().is_empty() {
        return Vec::new();
    }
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

/// The keys of the `[Service]` section of the service `name` that a
/// drop-in over it assigns empty -- from any of the machine's manager's
/// directories, of the unit's name, its type's or a prefix's, the one of the
/// directory that takes precedence where two share a name: what the unit's
/// own file assigned them systemd takes back, a command list emptied
/// (systemd.service(5), "Command lines") -- a package's `ExecReload=` a
/// module's drop-in clears, say. A drop-in's own lines after its empty one
/// are its own, asked of it as every drop-in is.
pub(crate) fn emptied_by_drop_ins(image: &Rootfs, name: &str) -> BTreeSet<String> {
    let entries = image.entries();
    let mut drop_ins: BTreeMap<&str, (&str, &[u8])> = BTreeMap::new();
    for directory in Manager::System.directories().iter().rev() {
        for within in drop_in_directories(name, "service") {
            let prefix = format!("{directory}{within}/");
            for (file, entry) in entries.range(prefix.clone()..) {
                let Some(own) = file.strip_prefix(&prefix) else {
                    break;
                };
                if !own.contains('/')
                    && std::path::Path::new(own)
                        .extension()
                        .is_some_and(|extension| extension == "conf")
                    && let Content::File(contents) = &entry.content
                {
                    drop_ins.insert(own, (file, contents));
                }
            }
        }
    }
    drop_ins
        .into_values()
        .flat_map(|(file, contents)| {
            lines_of(
                file,
                &String::from_utf8_lossy(contents),
                "Service",
                Read::After,
            )
        })
        .filter(|line| line.value.trim().is_empty())
        .map(|line| line.key)
        .collect()
}

/// Every service unit of the machine's manager in the image, as systemd
/// loads it ([`Loaded`]): the one of the directory that takes precedence
/// before another's of the same name, `/etc/systemd/system` before a
/// package's; a link -- an alias, or a unit masked -- not read; its
/// drop-ins from every directory, the one of the directory that takes
/// precedence before another's of the same name, read in the order of
/// their names.
pub(crate) fn services(image: &Rootfs) -> Vec<Loaded> {
    services_of(image, Manager::System)
}

/// Every target unit of the image as systemd loads it, as [`services`]
/// reads a service, its `[Install]` unread.
pub(crate) fn targets(image: &Rootfs) -> Vec<Loaded> {
    loaded(image, "target", "Install")
}

/// The section of its type's own of every unit of the type `kind` --
/// `[Timer]` of a timer, `[Socket]` of a socket -- by the unit's name, as
/// systemd loads the unit: as [`services`] loads a service, a unit masked
/// read by nobody.
pub(crate) fn sections(image: &Rootfs, kind: &str, section: &str) -> BTreeMap<String, Section> {
    loaded(image, kind, section)
        .into_iter()
        .map(|unit| (unit.name().to_owned(), unit.service))
        .collect()
}

/// Every unit of the type `kind` of the machine's manager in the image, as
/// [`services`] reads a service, the assignments of its section `own` in
/// [`Loaded::service`]: a socket's `[Socket]`.
pub(crate) fn loaded(image: &Rootfs, kind: &str, own: &str) -> Vec<Loaded> {
    loaded_of(image, Manager::System, kind, own)
}

/// Every service unit of `manager` in the image, read as [`services`]
/// reads the machine's, from its manager's directories
/// ([`Manager::directories`]).
pub(crate) fn services_of(image: &Rootfs, manager: Manager) -> Vec<Loaded> {
    loaded_of(image, manager, "service", "Service")
}

/// Every unit of the type `kind` of `manager` in the image, read from its
/// manager's directories as [`services_of`] reads a service, the
/// assignments of its section `own` in [`Loaded::service`].
fn loaded_of(image: &Rootfs, manager: Manager, kind: &str, own: &str) -> Vec<Loaded> {
    let suffix = format!(".{kind}");
    let directories = manager.directories();
    let entries = image.entries();
    let text = |path: &str| match entries.get(path).map(|entry| &entry.content) {
        Some(Content::File(contents)) => Some(String::from_utf8_lossy(contents).into_owned()),
        _ => None,
    };
    // Whatever is at a name in the directory that takes precedence decides
    // it: a link there is an alias, read under the name it points at, or a
    // unit masked, read by nobody.
    let mut units: BTreeMap<&str, &str> = BTreeMap::new();
    for directory in directories {
        for (path, _) in entries.range(directory.to_string()..) {
            let Some(name) = path.strip_prefix(directory) else {
                break;
            };
            if !name.contains('/') && name.ends_with(&suffix) {
                units.entry(name).or_insert(path);
            }
        }
    }
    units
        .into_iter()
        .filter(|(_, path)| text(path).is_some())
        .map(|(name, path)| {
            // Of drop-ins of one name, the one of the directory that takes
            // precedence, which is read last here.
            let mut drop_ins: BTreeMap<&str, (&str, String)> = BTreeMap::new();
            for directory in directories.iter().rev() {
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
                            drop_ins.insert(own, (file, contents));
                        }
                    }
                }
            }
            let files: Vec<(&str, String, Read)> = text(path)
                .map(|contents| (path, contents, Read::Own))
                .into_iter()
                .chain(
                    drop_ins
                        .into_values()
                        .map(|(file, contents)| (file, contents, Read::After)),
                )
                .collect();
            let of = |name: &str| {
                Section(
                    files
                        .iter()
                        .flat_map(|(file, contents, read)| lines_of(file, contents, name, *read))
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

/// Each service of the image's workload -- its `Slice=` the workload's, or a
/// slice beneath it -- that is throttled above a size (`MemoryHigh=`, as
/// systemd reads a size: bytes, or a whole number of `K`, `M`, `G` or `T`
/// of 1024 each), with it (decision 0411 item 8): none for one whose
/// throttle is no size, `infinity` or a share of the machine's, or which
/// says none.
pub(crate) fn workload_throttles(image: &Rootfs) -> Vec<atomos_config::requirements::Throttled> {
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
            Some(atomos_config::requirements::Throttled {
                unit: unit.name().to_owned(),
                high: size(unit.service.last("MemoryHigh")?)?,
            })
        })
        .collect()
}

/// What the image's workload's units declare of tasks
/// ([`workload_tasking`]) and the memory they are throttled above
/// ([`workload_throttles`]): what the build holds to the workload's bounds.
pub(crate) fn workload_bounds(
    image: &Rootfs,
) -> (
    Vec<atomos_config::requirements::Tasking>,
    Vec<atomos_config::requirements::Throttled>,
) {
    (workload_tasking(image), workload_throttles(image))
}

/// A size as systemd reads one in a unit's bound of memory: bytes, or a
/// whole number and `K`, `M`, `G` or `T`, each 1024 times the one before;
/// none for anything else -- `infinity`, a share, a fraction.
fn size(value: &str) -> Option<u64> {
    let (digits, factor) = [('K', 10), ('M', 20), ('G', 30), ('T', 40)]
        .into_iter()
        .find_map(|(unit, shift)| Some((value.strip_suffix(unit)?, 1_u64 << shift)))
        .unwrap_or((value, 1));
    digits.parse::<u64>().ok()?.checked_mul(factor)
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

/// Whether a file is a unit's own or one read after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read {
    /// A unit's own file: systemd loads nothing of a unit whose own file
    /// it refuses a line of.
    Own,
    /// A drop-in or a manager's configuration: systemd keeps what it read
    /// of it before a line it refuses.
    After,
}

/// The assignments of the sections named `section` of the file at `path`,
/// as the image keys it, whose text is `contents`, read as `read`, by the
/// one reader of unit files ([`atomos_unit_file::statements`]): none of a
/// unit's own file systemd refuses, those before the refusal of a drop-in
/// or a configuration.
fn lines_of(path: &str, contents: &str, section: &str, read: Read) -> Vec<Line> {
    let statements = atomos_unit_file::statements(contents);
    if read == Read::Own
        && statements
            .iter()
            .any(|statement| matches!(statement, Statement::Refused(_)))
    {
        return Vec::new();
    }
    let mut current = None;
    statements
        .into_iter()
        .filter_map(|statement| match statement {
            Statement::Header { name, .. } => {
                current = Some(name);
                None
            }
            Statement::Assigned(assignment) if current.as_deref() == Some(section) => Some(Line {
                file: format!("/{path}"),
                key: assignment.key,
                value: assignment.value,
            }),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    //! The directories the managers read, against the one list of them;
    //! where systemd puts a unit in a mount namespace of its own.

    use atomos_config::requirements::Tasking;
    use atomos_modulekit::rootfs::{Entry, Rootfs};

    use super::{Line, Loaded, Manager, Section, size, workload_tasking, workload_throttles};

    /// Lay `entry` at `path` of `image` as a package lays its units: for
    /// the tests of the units' readers beside these too.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    pub(crate) fn packaged(image: &mut Rootfs, path: &str, entry: Entry) {
        image
            .undergo(&[], vec![(path.trim_start_matches('/').to_owned(), entry)])
            .expect("a unit's path");
    }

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
                        Line {
                            file: "/usr/lib/systemd/system/atomos-a.service".to_owned(),
                            key: key.to_owned(),
                            value: value.to_owned(),
                        }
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
            packaged(&mut image, &path, Entry::file(contents, 0o644));
        }
        for instance in ["two@mdns.service", "two@ssdp.service"] {
            packaged(
                &mut image,
                &format!("{written}/multi-user.target.wants/{instance}"),
                Entry::symlink(format!("{systemd}/two@.service")),
            );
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

    /// Requirement: decision 0411 item 8 -- each unit of the workload is
    /// found with the size it is throttled above, as systemd reads it, so
    /// that the build holds it below the workload's own. Technique:
    /// partition -- a size in bytes and in each suffix, the workload's
    /// slice and one beneath it, another layer's, a slice of a like name,
    /// none said, `infinity` and a share. Oracle: systemd.resource-control(5),
    /// sizes in bytes or with `K`, `M`, `G` or `T` of 1024 each.
    #[test]
    fn the_workload_s_units_are_found_with_the_size_they_are_throttled_above() {
        let mut image = Rootfs::new();
        let systemd = "/usr/lib/systemd/system";
        for (path, contents) in [
            (
                "a.service",
                "[Service]\nSlice=workload.slice\nMemoryHigh=4743168\n",
            ),
            (
                "b.service",
                "[Service]\nSlice=workload-web.slice\nMemoryHigh=64M\n",
            ),
            (
                "c.service",
                "[Service]\nSlice=workload.slice\nMemoryHigh=2G\n",
            ),
            (
                "d.service",
                "[Service]\nSlice=workload.slice\nMemoryHigh=512K\n",
            ),
            (
                "e.service",
                "[Service]\nSlice=workload.slice\nMemoryHigh=1T\n",
            ),
            (
                "open.service",
                "[Service]\nSlice=workload.slice\nMemoryHigh=infinity\n",
            ),
            (
                "share.service",
                "[Service]\nSlice=workload.slice\nMemoryHigh=15%\n",
            ),
            ("none.service", "[Service]\nSlice=workload.slice\n"),
            (
                "agent.service",
                "[Service]\nSlice=base-agent.slice\nMemoryHigh=8M\n",
            ),
            (
                "alike.service",
                "[Service]\nSlice=workloads.slice\nMemoryHigh=8M\n",
            ),
        ] {
            packaged(
                &mut image,
                &format!("{systemd}/{path}"),
                Entry::file(contents, 0o644),
            );
        }
        let unit = |unit: &str, high: u64| atomos_config::requirements::Throttled {
            unit: unit.to_owned(),
            high,
        };
        assert_eq!(
            workload_throttles(&image),
            [
                unit("a.service", 4_743_168),
                unit("b.service", 64 << 20),
                unit("c.service", 2 << 30),
                unit("d.service", 512 << 10),
                unit("e.service", 1 << 40),
            ]
        );
        // A size too large to count is none.
        assert_eq!(size("18446744073709551615"), Some(u64::MAX));
        assert_eq!(size("17179869184T"), None);
        assert_eq!(size("M"), None);
    }

    /// Verifies: REQ-BOOT-212. Technique: partition. Oracle: systemd 257
    /// measured (`systemd --test`, 2026-12-28): a drop-in keeps what came
    /// before a header it refuses; a unit's own file it refuses a line of
    /// loads nothing.
    #[test]
    fn a_refused_line_ends_a_drop_in_and_takes_a_unit_s_own_file_whole() {
        let mut image = Rootfs::new();
        let systemd = "/usr/lib/systemd/system";
        for (path, contents) in [
            (
                format!("{systemd}/kept.service"),
                "[Service]\nExecStart=/usr/bin/true\n",
            ),
            (
                format!("{systemd}/kept.service.d/50-a.conf"),
                "[Service]\nSlice=workload.slice\nTasksMax=3\n[Broken\nTasksMax=9\n",
            ),
            (
                format!("{systemd}/refused.service"),
                "[Service]\nSlice=workload.slice\nTasksMax=5\n[Broken\n",
            ),
        ] {
            packaged(&mut image, &path, Entry::file(contents, 0o644));
        }
        assert_eq!(
            workload_tasking(&image),
            [Tasking {
                unit: "kept.service".to_owned(),
                most: Some(3),
            }]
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
            packaged(&mut image, &path, Entry::file(contents, 0o644));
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

    /// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: the directories
    /// the two managers read units from are, together, every directory of
    /// an image systemd reads units from, each read by one manager.
    /// Technique: equivalence of two definitions. Oracle:
    /// `atomos_objects::UNIT_DIRECTORIES`, the one list of them,
    /// written from systemd.unit(5).
    #[test]
    fn the_managers_read_every_directory_of_units_an_image_has() {
        let mut read: Vec<String> = Manager::BOTH
            .iter()
            .flat_map(|manager| manager.directories().iter())
            .map(|directory| format!("/{}", directory.trim_end_matches('/')))
            .collect();
        let count = read.len();
        read.sort();
        read.dedup();
        assert_eq!(read.len(), count);
        let mut listed: Vec<String> = atomos_objects::UNIT_DIRECTORIES
            .iter()
            .map(|directory| (*directory).to_owned())
            .collect();
        listed.sort();
        assert_eq!(read, listed);
    }

    /// Verifies: REQ-BUILD-794. Requirement: a dependency's names are read
    /// as systemd reads them -- an escape kept, an empty value taking
    /// nothing back -- by the one reading every rule of a dependency takes,
    /// where a list setting's empty value takes back what came before it.
    /// Technique: error guessing. Oracle: specification (systemd.unit(5):
    /// a dependency cannot be reset; "String Escaping for Inclusion in Unit
    /// Names").
    #[test]
    fn a_dependency_keeps_its_escapes_and_is_never_taken_back() {
        let section = service(&[
            // Blanks between names, more than one of them.
            "After=srv-my\\x2ddata.mount \t a.service",
            "After=",
            "After=b.service",
            "Environment=A=1",
            "Environment=",
            "Environment=B=2",
        ])
        .service;
        assert_eq!(
            section.dependencies("After"),
            ["srv-my\\x2ddata.mount", "a.service", "b.service"]
        );
        assert_eq!(section.listed("Environment"), ["B=2"]);
    }
}
