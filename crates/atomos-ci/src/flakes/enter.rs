// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask flakes enter`: a test program started under a round's
//! conditions -- its control group, its mask of permissions, a network of
//! its own, its zone -- by the driver's own program, which sets them on
//! itself and then becomes the test program (`execve(2)`), so that the
//! test program starts with every one of them and nothing else of the
//! driver's.
//!
//! **Its environment is cargo's** ([`handed`]): the one this process was
//! started with, which the rounds start it with -- the whole environment
//! cargo starts the test program with, as cargo's runner noted it in the
//! stage's build ([`super::built`], `cargo xtask programs record`): its
//! crate's variables, the `[env]` of cargo's configuration, its build's
//! library path -- and no `OUT_DIR`, which cargo gives a build script and
//! the compile, never a test program it runs (measured with cargo 1.101,
//! 2026-12-28). So the program is given what the affected and coverage
//! stages give it, by the same recording, never a list of names rebuilt
//! beside cargo: such a list gave it its crate's
//! directory and name alone, and atomos-sysroot's tests, which read the
//! sysroot `.cargo/config.toml` names, failed in every round and passed
//! under cargo (foldtraint3's stage 2, 2026-12-28). Over it the round's
//! zone, `TZ`; without it the jobserver's variables.
//!
//! Nothing else of the driver's means no descriptor but the standard
//! streams, and no jobserver: the job that starts the rounds is handed the
//! run's jobserver for the cargo it runs -- its two descriptors not closed
//! on exec, and `CARGO_MAKEFLAGS`, `MAKEFLAGS` and `MFLAGS` naming them --,
//! and every program it starts would inherit both. So every descriptor above the
//! standard three is marked close-on-exec here (`close_range(2)`), last
//! of the conditions, and the jobserver's variables are taken off what
//! the program is started with. A test program given them held the
//! driver's pipe: the compositor's leak search, which lists every
//! descriptor its program holds, counted that pipe in the flakes stage
//! alone (numbered on the build VMs, 2026-12-26: descriptors 4 and 5, the
//! run's jobserver, through `unshare` and Valgrind into the compositor;
//! roadmap M0.438).
//!
//! The kernel makes a user namespace only for a process of one thread
//! (`unshare(2)`), and a test program starts its threads before any test
//! runs: so the namespace is entered here, by a process of the driver's
//! that has started none, and never by the runner, whose threads read the
//! programs' ends. In it the process's user and group are mapped to
//! themselves (`/proc/self/uid_map`, with `setgroups` denied, as
//! `user_namespaces(7)` asks of an unprivileged process), the loopback is
//! brought up (`SIOCSIFFLAGS`) -- the one card a network namespace is made
//! with, down until then -- and the ephemeral ports narrowed to those
//! named. The program it then becomes, run by a user that is not root, is
//! given none of the namespace's capabilities: the kernel clears them on
//! `execve(2)`.
//!
//! What cannot be set is said in the program's log, a line that begins
//! with [`UNENTERED`], and the process ends with [`NOT_ENTERED`], the
//! program never started: the runner tells it by the line, as a test
//! program may end with that status itself.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use atomos_syscall_process::Errno;
use atomos_syscall_process::netdevice::{InterfaceFlags, interface_flags, set_interface_flags};
use atomos_syscall_process::process::close_on_exec_from;
use atomos_syscall_process::thread::{UnshareFlags, unshare};

use crate::process::Program;

/// The task's word after `flakes`.
pub const ENTER: &str = "enter";

/// The status the process ends with where a condition could not be set:
/// `env(1)`'s and `timeout(1)`'s for a command that could not be run, so
/// that it is never read as a test program's own.
pub const NOT_ENTERED: u8 = 125;

/// What the line that says why the program was not started begins with,
/// after `error: `; the why follows a colon.
pub const UNENTERED: &str = "could not be started under the round's conditions";

/// The variables that name a GNU make jobserver's descriptors, in the
/// order the `jobserver` crate reads them: the run's, which a test program
/// is never given (the module's documentation says why).
pub const JOBSERVER: [&str; 3] = ["CARGO_MAKEFLAGS", "MAKEFLAGS", "MFLAGS"];

/// Why a program could not be started under its round's conditions.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A condition named without its value.
    #[error("{option} names nothing")]
    Unvalued {
        /// The condition.
        option: String,
    },
    /// A mask that is none.
    #[error("{said:?} is no mask of permissions")]
    Mask {
        /// What was said.
        said: String,
    },
    /// A range of ports that is none.
    #[error("{said:?} is no range of ports, <low>-<high>")]
    Ports {
        /// What was said.
        said: String,
    },
    /// A word that is no condition.
    #[error("{word:?} is no condition")]
    Unknown {
        /// The word.
        word: String,
    },
    /// No program after `--`.
    #[error("no program named after --")]
    Unnamed,
    /// Its descriptors above the standard streams could not be marked
    /// close-on-exec.
    #[error("its descriptors above the standard streams could not be marked close-on-exec")]
    Inherited(#[source] Errno),
    /// It could not be moved into its group.
    #[error("it could not be moved into its group, {}", path.display())]
    Moved {
        /// The group's `cgroup.procs`.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The kernel gave it no user and network namespace of its own.
    #[error("unshare(CLONE_NEWUSER | CLONE_NEWNET) was refused")]
    Unshared(#[source] Errno),
    /// A file of the process's own could not be read.
    #[error("{path} could not be read")]
    Read {
        /// The file.
        path: &'static str,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A line `/proc/self/status` holds for every process it did not hold.
    #[error("/proc/self/status says no {key}")]
    Unsaid {
        /// The line's key.
        key: &'static str,
    },
    /// A file of the process's own could not be written.
    #[error("{path} could not be written")]
    Written {
        /// The file.
        path: &'static str,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// No socket to ask the loopback with.
    #[error("no socket to ask the loopback with could be made")]
    Socket(#[source] std::io::Error),
    /// The loopback's flags could not be read.
    #[error("the loopback's flags could not be read")]
    Flags(#[source] Errno),
    /// The loopback could not be brought up.
    #[error("the loopback could not be brought up")]
    Up(#[source] Errno),
}

/// The conditions a program is started under.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Conditions {
    /// The control group it is moved into first, where it is given one:
    /// its directory in the unified hierarchy.
    pub group: Option<PathBuf>,
    /// The mask of permissions.
    pub umask: Option<u32>,
    /// The ephemeral ports of a network of its own, where it has one.
    pub network: Option<(u16, u16)>,
    /// The zone, `TZ`.
    pub zone: Option<String>,
}

impl Conditions {
    /// The words `cargo xtask flakes enter` is handed for them, before the
    /// program's.
    #[must_use]
    pub fn words(&self) -> Vec<OsString> {
        let mut words = vec![OsString::from("flakes"), OsString::from(ENTER)];
        if let Some(group) = &self.group {
            words.extend([OsString::from("--group"), group.clone().into_os_string()]);
        }
        if let Some(umask) = self.umask {
            words.extend([OsString::from("--umask"), format!("{umask:03o}").into()]);
        }
        if let Some((low, high)) = self.network {
            words.extend([OsString::from("--network"), format!("{low}-{high}").into()]);
        }
        if let Some(zone) = &self.zone {
            words.extend([OsString::from("--zone"), OsString::from(zone)]);
        }
        words.push(OsString::from("--"));
        words
    }

    /// The conditions `arguments` name, the words after `enter`, and the
    /// program and its own arguments after `--`.
    ///
    /// # Errors
    ///
    /// What is out of its form: [`Error::Unvalued`], [`Error::Mask`],
    /// [`Error::Ports`], [`Error::Unknown`] or [`Error::Unnamed`].
    pub fn read(arguments: &[String]) -> Result<(Self, String, Vec<String>), Error> {
        let mut conditions = Self::default();
        let mut words = arguments.iter();
        while let Some(word) = words.next() {
            let mut value = || {
                words.next().cloned().ok_or_else(|| Error::Unvalued {
                    option: word.clone(),
                })
            };
            match word.as_str() {
                "--group" => conditions.group = Some(PathBuf::from(value()?)),
                "--umask" => {
                    let said = value()?;
                    conditions.umask = Some(
                        u32::from_str_radix(&said, 8)
                            .ok()
                            .filter(|mask| *mask <= 0o777)
                            .ok_or(Error::Mask { said })?,
                    );
                }
                "--network" => {
                    let said = value()?;
                    let ports = said
                        .split_once('-')
                        .and_then(|(low, high)| Some((low.parse().ok()?, high.parse().ok()?)))
                        .filter(|(low, high): &(u16, u16)| low <= high)
                        .ok_or(Error::Ports { said })?;
                    conditions.network = Some(ports);
                }
                "--zone" => conditions.zone = Some(value()?),
                "--" => {
                    let program = words.next().ok_or(Error::Unnamed)?;
                    return Ok((conditions, program.clone(), words.cloned().collect()));
                }
                other => {
                    return Err(Error::Unknown {
                        word: other.to_owned(),
                    });
                }
            }
        }
        Err(Error::Unnamed)
    }
}

/// `cargo xtask flakes enter <conditions> -- <program> <argument>...`:
/// the conditions set and the program become, or why not said and
/// [`NOT_ENTERED`].
pub fn main(arguments: &[String]) -> ExitCode {
    let output = atomos_output::Output::new(false);
    let failed = |error: &dyn std::error::Error| {
        output.error(&format!("{UNENTERED}: {}", atomos_error::said(error)));
        ExitCode::from(NOT_ENTERED)
    };
    let (conditions, file, rest) = match Conditions::read(arguments) {
        Ok(read) => read,
        Err(error) => return failed(&error),
    };
    if let Err(error) = entered(&conditions) {
        return failed(&error);
    }
    let becoming = Program::new(&file)
        .args(&rest)
        .environment(handed(std::env::vars_os(), conditions.zone.as_deref()));
    // The kernel's refusal names no file: the line names the program.
    let refused = becoming.replace_this_process();
    output.error(&format!(
        "{UNENTERED}: {} could not be run: {}",
        std::path::Path::new(&file).display(),
        atomos_error::said(&refused)
    ));
    ExitCode::from(NOT_ENTERED)
}

/// What the test program is started with of `environment`, the one this
/// process was started with -- cargo's, as the rounds hand it on (the
/// module's documentation says why): every variable but the jobserver's,
/// in its order, and `zone`, where the round names one, as `TZ` in place
/// of its own.
#[must_use]
pub fn handed(
    environment: impl IntoIterator<Item = (OsString, OsString)>,
    zone: Option<&str>,
) -> Vec<(OsString, OsString)> {
    let mut handed: Vec<(OsString, OsString)> = environment
        .into_iter()
        .filter(|(name, _)| {
            let jobserver = JOBSERVER.iter().any(|jobserver| *name == **jobserver);
            let zoned = zone.is_some() && *name == "TZ";
            !(jobserver || zoned)
        })
        .collect();
    if let Some(zone) = zone {
        handed.push((OsString::from("TZ"), OsString::from(zone)));
    }
    handed
}

/// The conditions set on this process, which has one thread: its group,
/// its mask, its network, and its descriptors above the standard streams
/// closed on exec.
///
/// # Errors
///
/// What the kernel or a file of its refused, named by what it was.
fn entered(conditions: &Conditions) -> Result<(), Error> {
    if let Some(group) = &conditions.group {
        let path = group.join("cgroup.procs");
        // "0" is the writing process itself (cgroups(7)).
        std::fs::write(&path, "0").map_err(|source| Error::Moved { path, source })?;
    }
    if let Some(umask) = conditions.umask {
        let _ = atomos_syscall_process::process::umask(umask);
    }
    if let Some((low, high)) = conditions.network {
        let (user, group) = ids()?;
        unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNET).map_err(Error::Unshared)?;
        for (path, value) in [
            ("/proc/self/setgroups", "deny".to_owned()),
            ("/proc/self/uid_map", format!("{user} {user} 1")),
            ("/proc/self/gid_map", format!("{group} {group} 1")),
            (
                "/proc/sys/net/ipv4/ip_local_port_range",
                format!("{low} {high}\n"),
            ),
        ] {
            std::fs::write(path, value).map_err(|source| Error::Written { path, source })?;
        }
        // Any socket of the namespace asks for its cards; one bound to no
        // address, as the loopback has none while it is down.
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").map_err(Error::Socket)?;
        let flags = interface_flags(&socket, "lo").map_err(Error::Flags)?;
        set_interface_flags(&socket, "lo", flags | InterfaceFlags::UP).map_err(Error::Up)?;
    }
    // Last, so that nothing set above hands on what it opened either.
    close_on_exec_from(3).map_err(Error::Inherited)
}

/// This process's user and group, as `/proc/self/status` says them: the
/// real IDs, the first of each line.
fn ids() -> Result<(u32, u32), Error> {
    let path = "/proc/self/status";
    let status = std::fs::read_to_string(path).map_err(|source| Error::Read { path, source })?;
    let first = |key: &'static str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|id| id.parse::<u32>().ok())
            .ok_or(Error::Unsaid { key })
    };
    Ok((first("Uid:")?, first("Gid:")?))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::{Conditions, handed, ids};

    /// Verifies: REQ-CI-655, REQ-CI-660. Technique: round trip over every condition.
    /// Oracle: the words the runner hands are read back as the conditions
    /// they were made of, and the program after `--`.
    #[test]
    fn the_words_of_a_round_s_conditions_are_read_back_as_they_were() {
        let conditions = Conditions {
            group: Some(PathBuf::from("/sys/fs/cgroup/a.scope/binaries/3")),
            umask: Some(0o002),
            network: Some((40_000, 41_023)),
            zone: Some("Australia/Lord_Howe".to_owned()),
        };
        let mut words: Vec<String> = conditions
            .words()
            .into_iter()
            .map(|word| word.to_string_lossy().into_owned())
            .collect();
        assert_eq!(words[..2], ["flakes", "enter"]);
        words.extend(["/bin/true".to_owned(), "--list".to_owned()]);
        assert_eq!(
            Conditions::read(&words[2..]).ok(),
            Some((
                conditions,
                "/bin/true".to_owned(),
                vec!["--list".to_owned()]
            ))
        );
        assert_eq!(
            Conditions::default().words(),
            [
                OsString::from("flakes"),
                OsString::from("enter"),
                OsString::from("--")
            ]
        );
    }

    /// Verifies: REQ-CI-448. Technique: partition over the malformed
    /// words. Oracle: specification -- each refused, naming what it was.
    #[test]
    fn a_condition_out_of_its_form_is_refused_by_name() {
        let read = |words: &[&str]| {
            Conditions::read(
                &words
                    .iter()
                    .map(|word| (*word).to_owned())
                    .collect::<Vec<_>>(),
            )
            .map_err(|error| atomos_error::said(&error))
        };
        assert_eq!(
            read(&["--umask", "8"]),
            Err("\"8\" is no mask of permissions".to_owned())
        );
        assert_eq!(
            read(&["--umask", "1777"]),
            Err("\"1777\" is no mask of permissions".to_owned())
        );
        assert_eq!(
            read(&["--network", "41023-40000"]),
            Err("\"41023-40000\" is no range of ports, <low>-<high>".to_owned())
        );
        assert_eq!(
            read(&["--network", "many"]),
            Err("\"many\" is no range of ports, <low>-<high>".to_owned())
        );
        assert_eq!(read(&["--zone"]), Err("--zone names nothing".to_owned()));
        assert_eq!(
            read(&["--speed", "1"]),
            Err("\"--speed\" is no condition".to_owned())
        );
        assert_eq!(read(&["--"]), Err("no program named after --".to_owned()));
        assert_eq!(
            read(&["--umask", "022"]),
            Err("no program named after --".to_owned())
        );
    }

    /// Verifies: REQ-CI-655, REQ-CI-6083. Technique: equivalence
    /// partitioning over the variables -- cargo's own, those of its
    /// configuration's `[env]`, its build's library path, the
    /// jobserver's, the zone -- with a round's zone and without. Oracle:
    /// specification -- the program is handed the environment it was
    /// started with whole, in its order, less the jobserver's variables,
    /// the round's zone in place of its own.
    #[test]
    fn the_program_is_handed_cargo_s_environment_less_the_jobserver_its_zone_the_round_s() {
        let pairs = |pairs: &[(&str, &str)]| -> Vec<(OsString, OsString)> {
            pairs
                .iter()
                .map(|(name, value)| (OsString::from(name), OsString::from(value)))
                .collect()
        };
        let cargo_s = pairs(&[
            ("CARGO_MANIFEST_DIR", "/w/crates/atomos-sysroot"),
            ("ATOMOS_SYSROOT", "/w/target/sysroot"),
            ("TZ", "UTC"),
            ("CARGO_MAKEFLAGS", "-j --jobserver-fds=4,5"),
            ("LD_LIBRARY_PATH", "/w/target/debug/deps"),
            ("MAKEFLAGS", "-j"),
            ("MFLAGS", "-j"),
            ("PATH", "/usr/bin"),
        ]);
        assert_eq!(
            handed(cargo_s.clone(), Some("Pacific/Kiritimati")),
            pairs(&[
                ("CARGO_MANIFEST_DIR", "/w/crates/atomos-sysroot"),
                ("ATOMOS_SYSROOT", "/w/target/sysroot"),
                ("LD_LIBRARY_PATH", "/w/target/debug/deps"),
                ("PATH", "/usr/bin"),
                ("TZ", "Pacific/Kiritimati"),
            ])
        );
        assert_eq!(
            handed(cargo_s, None),
            pairs(&[
                ("CARGO_MANIFEST_DIR", "/w/crates/atomos-sysroot"),
                ("ATOMOS_SYSROOT", "/w/target/sysroot"),
                ("TZ", "UTC"),
                ("LD_LIBRARY_PATH", "/w/target/debug/deps"),
                ("PATH", "/usr/bin"),
            ])
        );
        assert_eq!(handed(Vec::new(), None), Vec::new());
    }

    /// Verifies: REQ-CI-660. Technique: consistency with the kernel's own
    /// account. Oracle: the IDs are the process's own, as the C library's
    /// standard way of asking says them for the files a test makes.
    #[test]
    fn the_process_s_own_user_and_group_are_read() {
        let (user, group) = ids().expect("read");
        let probe = tempfile::tempdir().expect("a directory");
        let made = std::fs::metadata(probe.path()).expect("its owner");
        assert_eq!(
            (user, group),
            (
                std::os::unix::fs::MetadataExt::uid(&made),
                std::os::unix::fs::MetadataExt::gid(&made)
            )
        );
    }
}
