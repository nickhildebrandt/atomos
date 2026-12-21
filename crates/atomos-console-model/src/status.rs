// SPDX-License-Identifier: GPL-3.0-or-later

//! What runs in a terminal that a person should see at a glance: a
//! program of another user's rights, a connection to another machine, a
//! container entered -- upstream's `KgxStatus` (`kgx-train.h`) and the
//! rules that set it (`kgx-remote.h`, `kgx-playbox.h`, `kgx-process.c`).
//!
//! A [`Status`] is decided from the processes of the terminal's session,
//! each a [`Process`] read from what the kernel says of it
//! (`/proc/<pid>/status` and `/proc/<pid>/cmdline`, [`Process::read`]):
//!
//! - **privileged** where a process runs with the effective user 0
//!   (upstream's `kgx_process_get_is_root`, `euid == 0`);
//! - **remote** where a program's name is `ssh`, `telnet`, `mosh-client`,
//!   `mosh` or `et`, or it is `waypipe` with `ssh` or `telnet` among its
//!   arguments (`kgx_is_remote`);
//! - **container** where it is `toolbox enter`, or a program whose first
//!   argument names `distrobox` and whose second is `enter`
//!   (`kgx_is_playbox`).
//!
//! Upstream asks libgtop for the process tree under the shell every half
//! second, every two in the background. The port asks nothing of libgtop
//! and polls nothing: the host-spawn service reads the processes of the
//! shell's own unit -- exactly the session's, background jobs among them
//! -- when the terminal's contents changed, the one moment a new program
//! can have started or ended (the rulebook, R22.4 and R22.5).

/// The longest `/proc/<pid>/cmdline` read, in bytes: the kernel's own
/// limit on the arguments of one program is larger, but a program's name
/// and first arguments, all the rules read, are at its start.
pub const MAX_ARGUMENTS: usize = 64 * 1024;

/// The longest `/proc/<pid>/status` read, in bytes: the kernel writes
/// about 1.5 KiB.
pub const MAX_STATUS: usize = 16 * 1024;

/// The longest process title, in bytes, before its ellipsis (upstream's
/// `MAX_TITLE_LENGTH`).
pub const MAX_TITLE: usize = 100;

/// What runs in a terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Status {
    /// A process runs with the rights of the user 0.
    pub privileged: bool,
    /// A process connects to another machine.
    pub remote: bool,
    /// A process entered a container.
    pub container: bool,
}

impl Status {
    /// The status of a session whose processes are `processes`.
    #[must_use]
    pub fn of<'a>(processes: impl IntoIterator<Item = &'a Process>) -> Self {
        processes
            .into_iter()
            .fold(Self::default(), |status, process| Self {
                privileged: status.privileged || process.effective_user == 0,
                remote: status.remote || process.is_remote(),
                container: status.container || process.is_container(),
            })
    }

    /// The status as a set of bits, as the host-spawn service sends it:
    /// [`Self::PRIVILEGED`], [`Self::REMOTE`] and [`Self::CONTAINER`].
    #[must_use]
    pub const fn bits(self) -> u32 {
        (if self.privileged { Self::PRIVILEGED } else { 0 })
            | (if self.remote { Self::REMOTE } else { 0 })
            | (if self.container { Self::CONTAINER } else { 0 })
    }

    /// The status a set of bits says; bits it does not know are passed
    /// over.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self {
            privileged: bits & Self::PRIVILEGED != 0,
            remote: bits & Self::REMOTE != 0,
            container: bits & Self::CONTAINER != 0,
        }
    }

    /// The bit of [`Self::privileged`].
    pub const PRIVILEGED: u32 = 1 << 1;

    /// The bit of [`Self::remote`].
    pub const REMOTE: u32 = 1;

    /// The bit of [`Self::container`].
    pub const CONTAINER: u32 = 1 << 2;

    /// The one indicator shown where several hold, as upstream's icon
    /// chooses it (`kgx-icon-closures.h`): remote, then the container, then
    /// the rights.
    #[must_use]
    pub const fn indicator(self) -> Option<Indicator> {
        if self.remote {
            Some(Indicator::Remote)
        } else if self.container {
            Some(Indicator::Container)
        } else if self.privileged {
            Some(Indicator::Privileged)
        } else {
            None
        }
    }
}

/// The one indicator a tab and its window show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Indicator {
    /// Connected to another machine.
    Remote,
    /// In a container.
    Container,
    /// With the rights of the user 0.
    Privileged,
}

/// One process of a terminal's session, as the kernel describes it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Process {
    /// Its effective user.
    pub effective_user: u32,
    /// Its arguments, the program first; none for a kernel thread or a
    /// process that is ending.
    pub arguments: Vec<String>,
}

/// Why what the kernel said of a process could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// The status is longer than [`MAX_STATUS`].
    #[error("the process's status is longer than {MAX_STATUS} bytes")]
    TooLong,
    /// The status has no `Uid:` line of four numbers.
    #[error("the process's status names no user")]
    NoUser,
}

impl Process {
    /// The process `status` (`/proc/<pid>/status`) and `cmdline`
    /// (`/proc/<pid>/cmdline`, at most [`MAX_ARGUMENTS`] bytes of it)
    /// describe. Arguments that are no UTF-8 are read with U+FFFD in place
    /// of what is not: no rule names such a program.
    ///
    /// # Errors
    ///
    /// [`Unreadable`] where the status names no effective user.
    pub fn read(status: &[u8], cmdline: &[u8]) -> Result<Self, Unreadable> {
        if status.len() > MAX_STATUS {
            return Err(Unreadable::TooLong);
        }
        let effective_user = String::from_utf8_lossy(status)
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .and_then(effective)
            .ok_or(Unreadable::NoUser)?;
        let cmdline = cmdline.get(..MAX_ARGUMENTS).unwrap_or(cmdline);
        let arguments = cmdline
            .strip_suffix(b"\0")
            .unwrap_or(cmdline)
            .split(|byte| *byte == 0)
            .filter(|_| !cmdline.is_empty())
            .map(|argument| String::from_utf8_lossy(argument).into_owned())
            .collect();
        Ok(Self {
            effective_user,
            arguments,
        })
    }

    /// The process as a list of running commands shows it: its arguments
    /// joined by spaces, cut to [`MAX_TITLE`] bytes with an ellipsis where
    /// longer (upstream's process title, `kgx-process.c`, which wrote a
    /// space after every argument, the last included: F5 of the port);
    /// none for a process without arguments.
    #[must_use]
    pub fn title(&self) -> Option<String> {
        let whole = self.arguments.join(" ");
        if whole.is_empty() {
            return None;
        }
        if whole.len() <= MAX_TITLE {
            return Some(whole);
        }
        let cut = whole
            .get(..whole.floor_char_boundary(MAX_TITLE))
            .unwrap_or_default();
        Some(format!("{cut}\u{2026}"))
    }

    /// The program's name: the last part of its first argument.
    #[must_use]
    pub fn program(&self) -> Option<&str> {
        self.arguments.first().map(|first| basename(first))
    }

    /// Whether it connects to another machine (`kgx_is_remote`).
    #[must_use]
    pub fn is_remote(&self) -> bool {
        match self.program() {
            Some("ssh" | "telnet" | "mosh-client" | "mosh" | "et") => true,
            Some("waypipe") => self
                .arguments
                .iter()
                .skip(1)
                .any(|argument| argument == "ssh" || argument == "telnet"),
            _ => false,
        }
    }

    /// Whether it entered a container (`kgx_is_playbox`).
    #[must_use]
    pub fn is_container(&self) -> bool {
        let second = self.arguments.get(1).map(String::as_str);
        let third = self.arguments.get(2).map(String::as_str);
        (self.program() == Some("toolbox") && second == Some("enter"))
            || (second.map(basename) == Some("distrobox") && third == Some("enter"))
    }
}

/// The effective user of a `Uid:` line's numbers: real, effective, saved
/// and file system, separated by tabs.
fn effective(numbers: &str) -> Option<u32> {
    let numbers: Vec<&str> = numbers.split_ascii_whitespace().collect();
    match numbers.as_slice() {
        [_, effective, _, _] => effective.parse().ok(),
        _ => None,
    }
}

/// The last part of a path, as `g_path_get_basename` reads it: what
/// follows the last slash, or the whole where none ends it.
fn basename(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return if path.is_empty() { "" } else { "/" };
    }
    trimmed.rsplit_once('/').map_or(trimmed, |(_, last)| last)
}
