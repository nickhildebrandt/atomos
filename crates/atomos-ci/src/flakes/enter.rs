// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask __flakes enter`: a test program started under a round's
//! conditions -- its control group, its mask of permissions, a network of
//! its own, its zone -- by the driver's own program, which sets them on
//! itself and then becomes the test program (`execve(2)`), so that the
//! test program starts with every one of them and nothing else of the
//! driver's.
//!
//! Nothing else means no descriptor but the standard streams, and no
//! jobserver: the job that starts the rounds is told the run's jobserver
//! for the cargo it runs -- `CARGO_MAKEFLAGS`, `MAKEFLAGS` and `MFLAGS`
//! naming its named pipe --, and every program it starts would inherit
//! the variables, and any descriptor it holds open. So every descriptor
//! above the standard three is marked close-on-exec here
//! (`close_range(2)`), last of the conditions, and the jobserver's
//! variables are taken off what the program is started with. A test
//! program given a descriptor of the driver's held it: the compositor's
//! leak search, which lists every descriptor its program holds, counted
//! the run's jobserver, then a pipe handed by its descriptors, in the
//! flakes stage alone (numbered on the build VMs, 2026-12-26: descriptors
//! 4 and 5, through `unshare` and Valgrind into the compositor; roadmap
//! M0.438).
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
//! The temporary directory (`TMPDIR`) and the seed of the delays of the
//! program's buses of its own are variables it is given; its soft limit of
//! open files is set by util-linux's `prlimit(1)`, which this process
//! becomes and which becomes the program in turn, its hard limit left as it
//! is -- as the fuzz corpora's replay bounds its targets ([`crate::replay`]),
//! so that the driver makes no call of the limits' itself, whose one place
//! is atomos-syscall (§5d rule 11).
//!
//! What cannot be set is said in the program's log, a line that begins
//! with [`UNENTERED`], and the process ends with [`NOT_STARTED`], the
//! program never started -- the one status of that meaning of every
//! command that starts a test program: the runner tells it by the line, as a test
//! program may end with that status itself. Its words are the driver's own
//! ([`Conditions::words`]), read by the tree of `cargo xtask`
//! ([`ENTER`]).

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use atomos_arguments::Invocation;
use atomos_output::Output;
use atomos_syscall_process::Errno;
use atomos_syscall_process::jobserver;
use atomos_syscall_process::netdevice::{InterfaceFlags, interface_flags, set_interface_flags};
use atomos_syscall_process::process::close_on_exec_from;
use atomos_syscall_process::thread::{UnshareFlags, unshare};
use atomos_task_grammar::flakes::{
    BUS_DELAYS, DESCRIPTORS, Descriptors, ENTER, GROUP, Mask, TEMPORARY, UMASK, ZONE,
};
use atomos_task_grammar::programs::Ports;

use crate::process::Program;
use crate::programs::bound::Network;
use crate::programs::network::{self, UNPAIRED};
use crate::programs::stage::NOT_STARTED;
use crate::task::grammar::USAGE;
use crate::task::{self, Misread};

/// What the line that says why the program was not started begins with,
/// after `error: `; the why follows a colon.
pub const UNENTERED: &str = "could not be started under the round's conditions";

/// The variables cargo sets for every program it runs of its package
/// (The Cargo Book, "Environment variables", "Environment variables Cargo
/// sets for crates"): its manifest's directory and file, and each field of
/// its package ([`told`]). Beside them, it gives the variables of its
/// configuration, the loader's path of its build and what the package's
/// build script set (`cargo::rustc-env`), which the runner hands on as
/// cargo gives them, with what the stage and the driver placed for every
/// test ([`crate::admission::as_cargo_runs`]), and a process of the
/// driver's on the way hands on by name ([`crate::admission::handed_on`]).
pub const CARGO_TOLD: [&str; 16] = [
    "CARGO_MANIFEST_DIR",
    "CARGO_MANIFEST_PATH",
    "CARGO_PKG_VERSION",
    "CARGO_PKG_VERSION_MAJOR",
    "CARGO_PKG_VERSION_MINOR",
    "CARGO_PKG_VERSION_PATCH",
    "CARGO_PKG_VERSION_PRE",
    "CARGO_PKG_AUTHORS",
    "CARGO_PKG_NAME",
    "CARGO_PKG_DESCRIPTION",
    "CARGO_PKG_HOMEPAGE",
    "CARGO_PKG_REPOSITORY",
    "CARGO_PKG_LICENSE",
    "CARGO_PKG_LICENSE_FILE",
    "CARGO_PKG_RUST_VERSION",
    "CARGO_PKG_README",
];

/// What cargo tells a program it runs of `package`, as `cargo metadata`
/// says the package, each by its name in [`CARGO_TOLD`]: the manifest's
/// directory and file; the version whole and in its parts -- the
/// pre-release after the first `-` of what comes before a `+`, the build's
/// metadata in none of them, as the semantic version's grammar parts them;
/// the authors joined by `:`; and each other field as written, empty where
/// the manifest gives none, as cargo gives it empty.
#[must_use]
pub fn told(package: &crate::deps::metadata::Package) -> [(&'static str, OsString); 16] {
    let manifest = std::path::Path::new(&package.manifest_path);
    let directory = manifest
        .parent()
        .map_or_else(OsString::new, |directory| directory.as_os_str().to_owned());
    let core = package
        .version
        .split_once('+')
        .map_or(package.version.as_str(), |(core, _)| core);
    let (numbers, pre) = core.split_once('-').unwrap_or((core, ""));
    let mut parts = numbers.splitn(3, '.');
    let [major, minor, patch] = [parts.next(), parts.next(), parts.next()]
        .map(|part| OsString::from(part.unwrap_or_default()));
    let field = |value: &Option<String>| OsString::from(value.as_deref().unwrap_or_default());
    let values = [
        directory,
        manifest.as_os_str().to_owned(),
        OsString::from(&package.version),
        major,
        minor,
        patch,
        OsString::from(pre),
        OsString::from(package.authors.join(":")),
        OsString::from(&package.name),
        field(&package.description),
        field(&package.homepage),
        field(&package.repository),
        field(&package.license),
        field(&package.license_file),
        field(&package.rust_version),
        field(&package.readme),
    ];
    let mut names = CARGO_TOLD.into_iter();
    values.map(|value| (names.next().unwrap_or_default(), value))
}

atomos_error::error! {
    /// Why a program could not be started under its round's conditions.
    #[derive(Debug)]
    pub enum Error {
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
}

/// What `__flakes enter` was asked: the conditions, the program and its
/// own arguments.
pub type Asked = (Conditions, PathBuf, Vec<String>);

/// The conditions a program is started under.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Conditions {
    /// The control group it is moved into first, where it is given one:
    /// its directory in the unified hierarchy.
    pub group: Option<PathBuf>,
    /// The mask of permissions.
    pub umask: Option<u32>,
    /// The network it runs in.
    pub network: Network,
    /// The ephemeral ports of a network of its own, where they are kept to
    /// a range.
    pub ports: Option<Ports>,
    /// The zone, `TZ`.
    pub zone: Option<String>,
    /// The temporary directory, `TMPDIR`.
    pub temporary: Option<PathBuf>,
    /// The soft limit of open files.
    pub descriptors: Option<u64>,
    /// The seed its buses of its own draw their delays from
    /// ([`super::conditions::BUS_DELAYS`]).
    pub bus_delays: Option<String>,
}

impl Conditions {
    /// The words `cargo xtask __flakes enter` is handed for them, before
    /// the program's.
    #[must_use]
    pub fn words(&self) -> Vec<OsString> {
        let mut words = vec![
            OsString::from(atomos_task_grammar::flakes::FLAKES.name),
            OsString::from(ENTER.name),
        ];
        if let Some(group) = &self.group {
            words.extend([OsString::from("--group"), group.clone().into_os_string()]);
        }
        if let Some(umask) = self.umask {
            words.extend([OsString::from("--umask"), format!("{umask:03o}").into()]);
        }
        if self.network != Network::default() {
            words.extend([OsString::from("--network"), self.network.word().into()]);
        }
        if let Some(ports) = self.ports {
            words.extend([
                OsString::from("--ports"),
                format!("{}-{}", ports.low, ports.high).into(),
            ]);
        }
        if let Some(zone) = &self.zone {
            words.extend([OsString::from("--zone"), OsString::from(zone)]);
        }
        if let Some(temporary) = &self.temporary {
            words.extend([
                OsString::from("--temporary"),
                temporary.clone().into_os_string(),
            ]);
        }
        if let Some(descriptors) = self.descriptors {
            words.extend([
                OsString::from("--descriptors"),
                descriptors.to_string().into(),
            ]);
        }
        if let Some(seed) = &self.bus_delays {
            words.extend([OsString::from("--bus-delays"), OsString::from(seed)]);
        }
        words.push(OsString::from("--"));
        words
    }

    /// The conditions the command `invocation` names, and the program and
    /// its own arguments; none where it names ports for the machine's
    /// network ([`UNPAIRED`]).
    ///
    /// # Errors
    ///
    /// [`Misread`]: the tree and this reading of it disagree.
    pub fn asked(invocation: &Invocation) -> Result<Option<Asked>, Misread> {
        let Some((network, ports)) = network::asked(invocation, Network::default())? else {
            return Ok(None);
        };
        let conditions = Self {
            group: task::optional(invocation, &GROUP)?,
            umask: task::optional::<Mask>(invocation, &UMASK)?.map(|mask| mask.0),
            network,
            ports,
            zone: task::optional(invocation, &ZONE)?,
            temporary: task::optional(invocation, &TEMPORARY)?,
            descriptors: task::optional::<Descriptors>(invocation, &DESCRIPTORS)?
                .map(|descriptors| descriptors.0),
            bus_delays: task::optional(invocation, &BUS_DELAYS)?,
        };
        Ok(Some((
            conditions,
            task::operand(invocation, 0)?,
            task::operands(invocation, 1)?,
        )))
    }
}

/// `cargo xtask __flakes enter`, as `invocation` names it: the conditions
/// set and the program become, or why not said and [`NOT_STARTED`].
///
/// # Errors
///
/// [`Misread`]: the tree and this reading of it disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let Some((conditions, file, rest)) = Conditions::asked(invocation)? else {
        output.error(&format!("__flakes enter: {UNPAIRED}"));
        return Ok(ExitCode::from(USAGE.status));
    };
    if let Err(error) = entered(&conditions) {
        output.error(&format!("{UNENTERED}: {}", atomos_error::said(&error)));
        return Ok(ExitCode::from(NOT_STARTED));
    }
    let (mut becoming, first) = becoming(&conditions, &file, &rest);
    // The run's jobserver, which a test program is never given (the
    // module's documentation says why).
    for name in jobserver::VARIABLES {
        becoming = becoming.env_remove(name);
    }
    if let Some(zone) = &conditions.zone {
        becoming = becoming.env("TZ", zone);
    }
    if let Some(temporary) = &conditions.temporary {
        becoming = becoming.env("TMPDIR", temporary);
    }
    if let Some(seed) = &conditions.bus_delays {
        becoming = becoming.env(super::conditions::BUS_DELAYS, seed);
    }
    // What cargo tells a test program it runs, which a test reads, as the
    // runner handed it: the fixed environment takes cargo's variables, the
    // loader's path and the project's own -- what was placed, the
    // sysroot's among them -- off what the driver's own program was started
    // with.
    becoming = crate::admission::handed_on(becoming);
    // The kernel's refusal names no file: the line names the program it
    // is this process's to become first.
    let refused = becoming.replace_this_process();
    output.error(&format!(
        "{UNENTERED}: {} could not be run: {}",
        first.display(),
        atomos_error::said(&refused)
    ));
    Ok(ExitCode::from(NOT_STARTED))
}

/// What this process becomes, with the program it becomes first: the
/// program `file` with `rest`, or, where `conditions` lower its soft limit
/// of open files, `prlimit(1)` setting it and becoming the program -- the
/// hard limit left as it is (`<soft>:`).
fn becoming<'a>(
    conditions: &Conditions,
    file: &'a std::path::Path,
    rest: &[String],
) -> (Program, &'a std::path::Path) {
    match conditions.descriptors {
        Some(descriptors) => (
            Program::new(PRLIMIT)
                .arg(format!("--nofile={descriptors}:"))
                .arg("--")
                .arg(file)
                .args(rest),
            std::path::Path::new(PRLIMIT),
        ),
        None => (Program::new(file).args(rest), file),
    }
}

/// util-linux's program that sets a limit and becomes the program it is
/// given (`ci/tools.tsv`'s util-linux).
pub const PRLIMIT: &str = "prlimit";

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
    if conditions.network == Network::Own {
        let (user, group) = ids()?;
        unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNET).map_err(Error::Unshared)?;
        let ports = conditions.ports.map(|ports| {
            (
                "/proc/sys/net/ipv4/ip_local_port_range",
                format!("{} {}\n", ports.low, ports.high),
            )
        });
        for (path, value) in [
            ("/proc/self/setgroups", "deny".to_owned()),
            ("/proc/self/uid_map", format!("{user} {user} 1")),
            ("/proc/self/gid_map", format!("{group} {group} 1")),
        ]
        .into_iter()
        .chain(ports)
        {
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

    use atomos_arguments::{Asked, Environment, Refusal};

    use super::{Asked as Read, Conditions, Network, PRLIMIT, Ports, becoming, ids};
    use crate::task::grammar::PROGRAM;

    /// The words after `cargo xtask` read by its tree, then as the
    /// conditions and the program they name -- none where they name ports
    /// for the machine's network; the tree's refusal where it refuses them.
    fn read(words: &[OsString]) -> Result<Option<Read>, Refusal> {
        match atomos_arguments::read(&PROGRAM, words, &Environment::default()) {
            Ok(Asked::Run(invocation)) => {
                Ok(Conditions::asked(&invocation).expect("read as the tree declares it"))
            }
            Ok(other) => panic!("{words:?}: {other:?}"),
            Err(error) => Err(error.refusal),
        }
    }

    /// Verifies: REQ-CI-655, REQ-CI-660. Technique: round trip over every
    /// condition. Oracle: the words the runner hands are read back by the
    /// tree as the conditions they were made of, and the program after
    /// `--`, an option of its own among its arguments.
    #[test]
    fn the_words_of_a_round_s_conditions_are_read_back_as_they_were() {
        let conditions = Conditions {
            group: Some(PathBuf::from("/sys/fs/cgroup/a.scope/binaries/3")),
            umask: Some(0o002),
            network: Network::Own,
            ports: Some(Ports {
                low: 40_000,
                high: 41_023,
            }),
            zone: Some("Australia/Lord_Howe".to_owned()),
            temporary: Some(PathBuf::from("/srv/flakes-xfs/f0123456789abcdef")),
            descriptors: Some(1_024),
            bus_delays: Some("seed/11.1/atomos-a test/a".to_owned()),
        };
        let mut words = conditions.words();
        assert_eq!(words[..2], ["__flakes", "enter"]);
        words.extend(["/bin/true".into(), "--list".into()]);
        assert_eq!(
            read(&words),
            Ok(Some((
                conditions,
                PathBuf::from("/bin/true"),
                vec!["--list".to_owned()]
            )))
        );
        assert_eq!(
            Conditions::default().words(),
            [
                OsString::from("__flakes"),
                OsString::from("enter"),
                OsString::from("--")
            ]
        );
    }

    /// Verifies: REQ-CI-448. Technique: partition over the malformed
    /// words. Oracle: specification -- each refused by the tree, naming
    /// the option and why.
    #[test]
    fn a_condition_out_of_its_form_is_refused_by_name() {
        let refused = |words: &[&str]| {
            let mut given = vec![OsString::from("__flakes"), OsString::from("enter")];
            given.extend(words.iter().map(OsString::from));
            read(&given).expect_err("refused")
        };
        for (words, of) in [
            (&["--umask", "8", "--", "/p"][..], "--umask"),
            (&["--umask", "1777", "--", "/p"][..], "--umask"),
            (
                &["--network", "own", "--ports", "41023-40000", "--", "/p"][..],
                "--ports",
            ),
            (
                &["--network", "own", "--ports", "many", "--", "/p"][..],
                "--ports",
            ),
            (&["--network", "40000-41023", "--", "/p"][..], "--network"),
        ] {
            assert!(
                matches!(refused(words), Refusal::InvalidArgument { of: named, .. } if named == of),
                "{words:?}"
            );
        }
        assert!(matches!(
            refused(&["--ports", "40000-41023", "--", "/p"]),
            Refusal::Requires(..)
        ));
        let unpaired: Vec<OsString> = [
            "__flakes",
            "enter",
            "--network",
            "machine",
            "--ports",
            "1-2",
            "--",
            "/p",
        ]
        .map(OsString::from)
        .to_vec();
        assert_eq!(read(&unpaired), Ok(None));
        assert!(matches!(refused(&["--zone"]), Refusal::Scan(_)));
        assert!(matches!(refused(&["--temporary"]), Refusal::Scan(_)));
        for count in ["0", "many", "-1"] {
            assert!(
                matches!(
                    refused(&["--descriptors", count, "--", "/p"]),
                    Refusal::InvalidArgument { of, .. } if of == "--descriptors"
                ),
                "{count}"
            );
        }
        assert!(matches!(
            refused(&["--speed", "1", "--", "/p"]),
            Refusal::Scan(_)
        ));
        assert!(matches!(refused(&["--"]), Refusal::MissingOperand(_)));
        assert!(matches!(
            refused(&["--umask", "022"]),
            Refusal::MissingOperand(_)
        ));
    }

    /// Verifies: REQ-CI-655. Technique: partition over the soft limit of
    /// open files. Oracle: prlimit(1) -- `--nofile=<soft>:` sets the soft
    /// limit alone and becomes the program after `--`; the program a
    /// refusal names is the one this process becomes first.
    #[test]
    fn the_program_is_become_through_prlimit_where_its_row_lowers_the_limit() {
        let rest = ["--nocapture".to_owned()];
        let file = std::path::Path::new("/t/window-01");
        let few = Conditions {
            descriptors: Some(1_024),
            ..Conditions::default()
        };
        let (program, first) = becoming(&few, file, &rest);
        assert_eq!(
            program.said(),
            "prlimit --nofile=1024: -- /t/window-01 --nocapture"
        );
        assert_eq!(first, std::path::Path::new(PRLIMIT));
        let (program, first) = becoming(&Conditions::default(), file, &rest);
        assert_eq!(program.said(), "/t/window-01 --nocapture");
        assert_eq!(first, file);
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
