// SPDX-License-Identifier: Apache-2.0

//! The readers of the other files that start a program, for the audit: PAM's
//! stacks, sshd's configuration and the keys it is given, the bus's
//! configuration and activation files, desktop entries, kmod's
//! configuration, and the accounts' login shells.

use std::collections::BTreeMap;

use atomos_plugin_registries::pam;

use super::{Error, Searched, UNKNOWN, file_name};

/// Whether `path` is a PAM stack: a file of a directory Linux-PAM reads
/// stacks from in the base's layout, the directories the registries' edges
/// read them from (`crate::edges::pam_directories`).
pub(super) fn a_pam_stack(path: &str) -> bool {
    crate::edges::pam_directories().iter().any(|directory| {
        path.strip_prefix(directory.as_str())
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|name| !name.contains('/'))
    })
}

/// The options `pam_exec` takes before its command (`pam_exec(8)`),
/// compared without case: a word whole, or, ending in `=`, a value's
/// beginning.
pub(super) const PAM_EXEC_OPTIONS: &[&str] = &[
    "debug",
    "expose_authtok",
    "quiet",
    "quiet_log",
    "seteuid",
    "stdout",
    "log=",
    "type=",
];

/// Each rule of a PAM stack that hands a program to `pam_exec`, with its
/// line and the program's command: the module's arguments after its
/// options, the first word that begins with `/` or is no option of its
/// being the program, as `pam_exec` takes it. The stack is read by the one
/// reader of PAM's stacks (`atomos_plugin_registries::pam`).
///
/// # Errors
///
/// [`pam::Error`] for a stack PAM refuses or reads otherwise than it is
/// written.
pub(super) fn pam_programs(text: &str) -> Result<Vec<(String, Vec<String>)>, pam::Error> {
    let stack = pam::read(text)?;
    let lines: BTreeMap<usize, String> = pam::lines(text)?.into_iter().collect();
    let mut found = Vec::new();
    for rule in &stack.rules {
        let pam::Entry::Module {
            path, arguments, ..
        } = &rule.entry
        else {
            continue;
        };
        if file_name(path) != "pam_exec.so" {
            continue;
        }
        let command: Vec<String> = arguments
            .iter()
            .skip_while(|word| {
                !word.starts_with('/')
                    && PAM_EXEC_OPTIONS.iter().any(|option| {
                        let lower = word.to_ascii_lowercase();
                        if option.ends_with('=') {
                            lower.starts_with(option)
                        } else {
                            lower == *option
                        }
                    })
            })
            .cloned()
            .collect();
        if !command.is_empty() {
            let line = lines
                .get(&rule.line)
                .map_or_else(String::new, |line| line.trim().to_owned());
            found.push((line, command));
        }
    }
    Ok(found)
}

/// Whether `path` is sshd's configuration, or a part of it.
pub(super) fn an_sshd_configuration(path: &str) -> bool {
    path == "etc/ssh/sshd_config"
        || path
            .strip_prefix("etc/ssh/sshd_config.d/")
            .is_some_and(|name| !name.contains('/') && name.strip_suffix(".conf").is_some())
}

/// Each line of sshd's configuration that starts a command through the
/// account's shell (`sshd_config(5)`; `do_child` runs it as `$SHELL -c`): a
/// forced command (`ForceCommand`), and an external subsystem's
/// (`Subsystem <name> <command>`). `none` and the in-process
/// `internal-sftp` start nothing.
pub(super) fn forced_commands(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| {
            let mut words = line.splitn(2, [' ', '\t', '=']);
            let keyword = words.next().unwrap_or_default();
            let rest = words.next().unwrap_or_default().trim();
            let command = if keyword.eq_ignore_ascii_case("ForceCommand") {
                rest
            } else if keyword.eq_ignore_ascii_case("Subsystem") {
                rest.split_once([' ', '\t'])
                    .map_or("", |(_, command)| command.trim())
            } else {
                return false;
            };
            let program = command.split_whitespace().next().unwrap_or_default();
            !program.is_empty()
                && !program.eq_ignore_ascii_case("none")
                && program != "internal-sftp"
        })
        .map(str::to_owned)
        .collect()
}

/// Each line of sshd's configuration that names a program sshd runs itself
/// (`AuthorizedKeysCommand`, `AuthorizedPrincipalsCommand`), with its
/// words: `none` names none.
pub(super) fn key_commands(text: &str) -> Vec<(String, Vec<String>)> {
    text.lines()
        .map(str::trim)
        .filter_map(|line| {
            let (keyword, rest) = line.split_once([' ', '\t', '='])?;
            let named = keyword.eq_ignore_ascii_case("AuthorizedKeysCommand")
                || keyword.eq_ignore_ascii_case("AuthorizedPrincipalsCommand");
            let command: Vec<String> = rest
                .trim_start_matches([' ', '\t', '='])
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            (named
                && command
                    .first()
                    .is_some_and(|program| !program.eq_ignore_ascii_case("none")))
            .then(|| (line.to_owned(), command))
        })
        .collect()
}

/// Whether `path` is a file sshd runs with `/bin/sh` at a login: the
/// system's `sshrc`, or an account's `~/.ssh/rc`.
pub(super) fn an_sshrc(path: &str) -> bool {
    path == "etc/ssh/sshrc" || path.ends_with("/.ssh/rc")
}

/// Whether `path` is a configuration of the message bus's daemon, which may
/// name the helper that starts the system bus's services.
pub(super) fn a_bus_configuration(path: &str) -> bool {
    ["usr/share/dbus-1/", "etc/dbus-1/"]
        .iter()
        .any(|directory| {
            path.strip_prefix(directory).is_some_and(|name| {
                matches!(name, "system.conf" | "session.conf")
                    || name
                        .strip_prefix("system.d/")
                        .or_else(|| name.strip_prefix("session.d/"))
                        .is_some_and(|name| {
                            !name.contains('/') && name.strip_suffix(".conf").is_some()
                        })
            })
        })
}

/// Each `<servicehelper>` of a bus configuration, with its program: the
/// helper the system bus starts every service it activates through.
pub(super) fn service_helpers(text: &str) -> Vec<(String, Vec<String>)> {
    text.match_indices("<servicehelper>")
        .filter_map(|(at, open)| {
            let rest = &text[at + open.len()..];
            let helper = rest.split_once("</servicehelper>")?.0.trim();
            Some((
                format!("<servicehelper>{helper}</servicehelper>"),
                vec![helper.to_owned()],
            ))
        })
        .collect()
}

/// Whether `path` is a file of keys sshd takes a login by.
pub(super) fn a_file_of_keys(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.starts_with("authorized_keys") || path.starts_with("etc/ssh/authorized_keys/")
}

/// Each key of a file of keys that forces a command (`command="..."`),
/// which sshd hands to the account's shell to run.
pub(super) fn keyed_commands(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .filter(|line| {
            key_options(line).iter().any(|option| {
                option
                    .get(.."command=".len())
                    .is_some_and(|name| name.eq_ignore_ascii_case("command="))
            })
        })
        .map(str::to_owned)
        .collect()
}

/// The options a line of a file of keys begins with, as sshd reads them:
/// up to the first blank outside a quoted value, a comma between two.
pub(super) fn key_options(line: &str) -> Vec<String> {
    let mut options = Vec::new();
    let mut option = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for character in line.chars() {
        if !quoted && matches!(character, ' ' | '\t') {
            break;
        }
        if !quoted && character == ',' {
            options.push(std::mem::take(&mut option));
            continue;
        }
        if character == '"' && !escaped {
            quoted = !quoted;
        }
        escaped = character == '\\' && !escaped;
        option.push(character);
    }
    options.push(option);
    options
}

/// How the program of the file at `path` is found where it is a D-Bus
/// activation file -- by its path alone, as the bus's helper `execve`s it
/// -- or a desktop entry, as `execvp` finds it; none where it is neither.
pub(super) fn an_exec_file(path: &str) -> Option<Searched> {
    let in_one_of = |directories: &[&str], extension: &str| {
        directories.iter().any(|directory| {
            path.strip_prefix(directory)
                .is_some_and(|name| !name.contains('/') && name.ends_with(extension))
        })
    };
    // GLib reads the applications' directories with every directory in
    // them.
    let in_a_tree_of = |directories: &[&str], extension: &str| {
        directories.iter().any(|directory| {
            path.strip_prefix(directory)
                .is_some_and(|name| name.ends_with(extension))
        })
    };
    if in_one_of(
        &[
            "usr/share/dbus-1/services/",
            "usr/share/dbus-1/system-services/",
            "usr/lib/dbus-1/services/",
            "usr/lib/dbus-1/system-services/",
            "usr/local/share/dbus-1/services/",
            "usr/local/share/dbus-1/system-services/",
        ],
        ".service",
    ) {
        Some(Searched::Absolute)
    } else if in_a_tree_of(
        &["usr/share/applications/", "usr/local/share/applications/"],
        ".desktop",
    ) || in_one_of(
        &["etc/xdg/autostart/", "usr/share/xdg/autostart/"],
        ".desktop",
    ) {
        Some(Searched::Path)
    } else {
        None
    }
}

/// A desktop entry's value as GLib's key file decodes it before its
/// command is split (`g_key_file_parse_value_as_string`): `\s` a space,
/// `\n`, `\t`, `\r` and `\\`.
///
/// # Errors
///
/// An escape the key file does not decode, for which GLib refuses the
/// value.
pub(super) fn key_file_value(value: &str) -> Result<String, Error> {
    let mut decoded = String::new();
    let mut characters = value.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            decoded.push(character);
            continue;
        }
        decoded.push(match characters.next() {
            Some('s') => ' ',
            Some('n') => '\n',
            Some('t') => '\t',
            Some('r') => '\r',
            Some('\\') => '\\',
            other => {
                return Err(Error::Escape {
                    escape: format!("{other:?} after a backslash of a key file"),
                });
            }
        });
    }
    Ok(decoded)
}

/// A desktop entry's command with its field codes as GLib expands them
/// before it splits the command (`expand_macro`): `%%` a `%`, and every
/// other -- a file, a URL, the entry's name or path, a code GLib drops --
/// a word only the launch fills in ([`UNKNOWN`]).
pub(super) fn field_codes(command: &str) -> String {
    let mut expanded = String::new();
    let mut characters = command.chars();
    while let Some(character) = characters.next() {
        if character != '%' {
            expanded.push(character);
            continue;
        }
        match characters.next() {
            Some('%') => expanded.push('%'),
            _ => expanded.push(UNKNOWN),
        }
    }
    expanded
}

/// Each `Exec=` line of a bus file or a desktop entry, with its command.
pub(super) fn exec_lines(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == "Exec").then(|| (line.to_owned(), value.trim().to_owned()))
        })
        .collect()
}

/// Whether `path` is a file of kmod's configuration.
pub(super) fn a_modprobe_file(path: &str) -> bool {
    [
        "etc/modprobe.d/",
        "run/modprobe.d/",
        "usr/local/lib/modprobe.d/",
        "usr/lib/modprobe.d/",
        "lib/modprobe.d/",
    ]
    .iter()
    .any(|directory| {
        path.strip_prefix(directory).is_some_and(|name| {
            !name.contains('/')
                && (name.strip_suffix(".conf").is_some() || name.strip_suffix(".alias").is_some())
        })
    })
}

/// Each `install` and `remove` line of kmod's configuration, whose command
/// kmod hands to a shell (modprobe.d(5)), however short: a line that does
/// not begin with `#`, whose first word, at blanks and tabs, is one of the
/// two (`kmod_config_parse`).
pub(super) fn modprobe_commands(text: &str) -> Vec<String> {
    kmod_lines(text)
        .into_iter()
        .filter(|line| {
            !line.starts_with('#')
                && line
                    .split([' ', '\t'])
                    .find(|word| !word.is_empty())
                    .is_some_and(|keyword| keyword == "install" || keyword == "remove")
        })
        .collect()
}

/// The lines of kmod's configuration, as kmod reads them byte by byte
/// (`freadline_wrapped`): a backslash before a newline joins the two lines,
/// both dropped; before anything else it is dropped and the character after
/// it kept, a backslash too, which then escapes nothing.
pub(super) fn kmod_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        match character {
            '\n' => lines.push(std::mem::take(&mut line)),
            '\\' => {
                if let Some(kept) = characters.next().filter(|kept| *kept != '\n') {
                    line.push(kept);
                }
            }
            _ => line.push(character),
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// Each account's login shell in `/etc/passwd`.
pub(super) fn login_shells(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let shell = line.split(':').nth(6)?.trim();
            (!shell.is_empty()).then(|| shell.to_owned())
        })
        .collect()
}
