// SPDX-License-Identifier: GPL-3.0-or-later

//! A shell's unit: what the Console asked for ([`Request`]), and the
//! transient unit the service asks the person's service manager to start
//! for it ([`start_unit`]).
//!
//! The unit is a service of its own in `app.slice`, as GNOME Terminal and
//! VTE put each terminal's processes in a scope of their own, and as the
//! person's other apps are (the rulebook, R22.46):
//!
//! - `Type=exec`: its start job ends once systemd executed the shell, so
//!   that a shell that cannot be executed is the Console's error, said,
//!   rather than a terminal that stays empty;
//! - `TTYPath=` the pseudo-terminal's terminal side, and standard input,
//!   output and error on it (`tty`): systemd opens it in a session of the
//!   shell's own and makes it the shell's controlling terminal, as a
//!   terminal's child has it;
//! - `ExitType=cgroup`: the unit lives as long as a process of it does, so
//!   that a job the person started with `nohup` or `disown` outlives the
//!   tab, as it outlives any terminal's -- the main process's end alone
//!   would stop the unit and kill it;
//! - `IgnoreSIGPIPE=no`: a shell's pipelines rely on `SIGPIPE` ending the
//!   writer (`yes | head`), which systemd ignores in a service by default;
//! - `SendSIGHUP=yes`: a unit stopped hangs its shell up as a closed
//!   terminal does;
//! - `CollectMode=inactive-or-failed`: a shell that failed leaves no unit
//!   behind;
//! - `WorkingDirectory=` the directory asked for, `-` before it so that one
//!   gone since is not fatal, or `~`, the home;
//! - `Environment=` `TERM=xterm-256color` and `COLORTERM=truecolor`, VTE's
//!   own (`vte_pty_child_setup`), and `VTE_VERSION` where the Console said
//!   it, which turns on VTE's shell integration; everything else is the
//!   person's session's, which the service manager holds.
//!
//! The program is the person's login shell, `$SHELL` as the service manager
//! sets it for every user service from the person's user record; a command
//! the Console was asked to run takes its place, a program without a slash
//! found by that shell on the person's `PATH`.

use std::path::{Path, PathBuf};

use atomos_console_model::interface;
use atomos_dbus::message::Message;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};

use crate::manager;

/// The shell where the service manager names none, or one that is no
/// absolute path.
pub const FALLBACK_SHELL: &str = "/bin/sh";

/// What a shell's unit's name starts with; 32 hexadecimal digits and
/// `.service` follow.
pub const UNIT_PREFIX: &str = "app-atomos-console-shell-";

/// The terminal type the shell is told.
pub const TERM: &str = "xterm-256color";

/// The longest command the Console may ask for, in arguments.
pub const MAX_ARGUMENTS: usize = 4096;

/// What the Console asked for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Request {
    /// The directory to start in.
    pub directory: Option<PathBuf>,
    /// The command to run in place of the shell.
    pub command: Vec<String>,
    /// VTE's version, `VTE_VERSION`.
    pub terminal_version: Option<u32>,
    /// Whether Ctrl+S and Ctrl+Q stop and start the output.
    pub flow_control: bool,
}

/// Why options are no request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Invalid {
    /// The options are no `a{sv}`.
    #[error("the options are no dictionary of variants")]
    NoOptions,
    /// An option the interface does not have.
    #[error("there is no option {0:?}")]
    Unknown(String),
    /// An option of the wrong type, or of a value it cannot have.
    #[error("the option {0:?} is of the wrong type or value")]
    Value(&'static str),
}

impl Request {
    /// The request `options` -- [`interface::OPEN`]'s `a{sv}` -- make.
    ///
    /// # Errors
    ///
    /// [`Invalid`] where an option is unknown, or of the wrong type or
    /// value: a directory that is no absolute path, a command that is empty
    /// or holds a NUL.
    pub fn read(options: Option<&Value>) -> Result<Self, Invalid> {
        let options = options
            .and_then(Value::array)
            .filter(|array| {
                *array.element() == Type::DictEntry(Box::new(Type::String), Box::new(Type::Variant))
            })
            .ok_or(Invalid::NoOptions)?;
        let mut request = Self::default();
        for (key, value) in options.entries() {
            let value = value.variant();
            match key.string() {
                Some(interface::DIRECTORY) => {
                    let directory = value
                        .and_then(Value::string)
                        .map(PathBuf::from)
                        .filter(|directory| directory.is_absolute())
                        .ok_or(Invalid::Value(interface::DIRECTORY))?;
                    request.directory = Some(directory);
                }
                Some(interface::COMMAND) => {
                    let command: Option<Vec<String>> =
                        value.and_then(Value::array).and_then(|array| {
                            array
                                .items()
                                .iter()
                                .map(|argument| argument.string().map(str::to_owned))
                                .collect()
                        });
                    request.command = command
                        .filter(|command| !command.is_empty() && command.len() <= MAX_ARGUMENTS)
                        .ok_or(Invalid::Value(interface::COMMAND))?;
                }
                Some(interface::FLOW_CONTROL) => {
                    request.flow_control = value
                        .and_then(Value::boolean)
                        .ok_or(Invalid::Value(interface::FLOW_CONTROL))?;
                }
                Some(interface::TERMINAL_VERSION) => {
                    request.terminal_version = Some(
                        value
                            .and_then(Value::uint32)
                            .ok_or(Invalid::Value(interface::TERMINAL_VERSION))?,
                    );
                }
                key => return Err(Invalid::Unknown(key.unwrap_or_default().to_owned())),
            }
        }
        Ok(request)
    }
}

/// The name of a shell's unit, from 16 random bytes.
#[must_use]
pub fn unit_name(random: [u8; 16]) -> String {
    format!("{UNIT_PREFIX}{}.service", hex::encode(random))
}

/// Whether `name` is a shell's unit's: the one name [`unit_name`] makes.
#[must_use]
pub fn is_shell_unit(name: &str) -> bool {
    name.strip_prefix(UNIT_PREFIX)
        .and_then(|rest| rest.strip_suffix(".service"))
        .is_some_and(|digits| {
            digits.len() == 32
                && digits
                    .bytes()
                    .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// The person's shell, `shell` (`$SHELL`) where it is an absolute path,
/// else [`FALLBACK_SHELL`].
#[must_use]
pub fn login_shell(shell: Option<&Path>) -> PathBuf {
    shell
        .filter(|shell| shell.is_absolute())
        .map_or_else(|| PathBuf::from(FALLBACK_SHELL), Path::to_path_buf)
}

/// The program and arguments the unit runs for `request`, with `shell` the
/// person's shell: the shell alone, or the command -- through the shell,
/// where its program has no slash, so that it is found on the person's
/// `PATH` (`exec "$0" "$@"`).
#[must_use]
pub fn arguments(request: &Request, shell: &Path) -> (String, Vec<String>) {
    let shell = shell.to_string_lossy().into_owned();
    match request.command.first() {
        None => (shell.clone(), vec![shell]),
        Some(program) if program.contains('/') => (program.clone(), request.command.clone()),
        Some(_) => {
            let mut arguments = vec![
                shell.clone(),
                "-c".to_owned(),
                "exec \"$0\" \"$@\"".to_owned(),
            ];
            arguments.extend(request.command.iter().cloned());
            (shell, arguments)
        }
    }
}

/// The manager's method that starts a unit of a program the caller names,
/// which CONTRIBUTING §3's clause on the host-spawn service grants this
/// one file alone.
pub const START: &str = "StartTransientUnit";

/// The [`START`] call that starts `request`'s shell -- `shell`,
/// the person's -- as the unit `unit`, on the terminal at `terminal`.
///
/// # Errors
///
/// What making the message failed with: never, for a request
/// [`Request::read`] read.
pub fn start_unit(
    request: &Request,
    unit: &str,
    terminal: &Path,
    shell: &Path,
) -> Result<Message, manager::Error> {
    let (program, arguments) = arguments(request, shell);
    let directory = request.directory.as_ref().map_or_else(
        || "~".to_owned(),
        |directory| format!("-{}", directory.to_string_lossy()),
    );
    let mut environment = vec![format!("TERM={TERM}"), "COLORTERM=truecolor".to_owned()];
    environment.extend(
        request
            .terminal_version
            .map(|version| format!("VTE_VERSION={version}")),
    );
    let exec = Value::Struct(vec![program.into(), strings(arguments)?, false.into()]);
    let properties = vec![
        property("Description", "Shell of Console".into()),
        property("Type", "exec".into()),
        property("ExitType", "cgroup".into()),
        property("Slice", "app.slice".into()),
        property("CollectMode", "inactive-or-failed".into()),
        property("IgnoreSIGPIPE", false.into()),
        property("SendSIGHUP", true.into()),
        property("TTYPath", terminal.to_string_lossy().into_owned().into()),
        property("StandardInput", "tty".into()),
        property("StandardOutput", "tty".into()),
        property("StandardError", "tty".into()),
        property("WorkingDirectory", directory.into()),
        property("Environment", strings(environment)?),
        property(
            "ExecStart",
            Value::Array(Array::new(exec.type_of(), vec![exec])?),
        ),
    ];
    let properties = Array::new(Type::Struct(vec![Type::String, Type::Variant]), properties)?;
    let auxiliary = Array::new(
        Type::Struct(vec![
            Type::String,
            Type::Array(Box::new(Type::Struct(vec![Type::String, Type::Variant]))),
        ]),
        Vec::new(),
    )?;
    manager::call(
        START,
        vec![
            unit.into(),
            "fail".into(),
            Value::Array(properties),
            Value::Array(auxiliary),
        ],
    )
}

/// A property of a transient unit: `(sv)`.
fn property(name: &str, value: Value) -> Value {
    Value::Struct(vec![name.into(), Value::Variant(Box::new(value))])
}

/// `strings` as an `as`.
fn strings(strings: Vec<String>) -> Result<Value, manager::Error> {
    Ok(Value::Array(Array::new(
        Type::String,
        strings.into_iter().map(Value::from).collect(),
    )?))
}
