// SPDX-License-Identifier: Apache-2.0

//! QEMU started on a machine ([`Machine::started`]) and held while it runs
//! ([`Hypervisor`]): the one start of a machine's hypervisor, `atomos
//! test`'s and the harness's alike, so that neither writes it and neither
//! names QEMU (roadmap M0.265). What QEMU is, and what it is told, are this
//! module's alone: each side reads the command line it is told but starts
//! nothing with it, and the start of `atomos test`'s machine
//! (CONTRIBUTING.md §15.9) is made here, where `atomos test` asks for it.
//!
//! ## Every socket it serves made before it starts
//!
//! QEMU makes no listening socket of its own. Each socket it serves
//! ([`Machine::served`]) -- QMP, its serial line where a test types at it,
//! a wire's end that listens, its ports -- is made here first: what an
//! earlier machine left at its name taken away, bound at its name in the
//! machine's directory through the directory's descriptor (§5d rule 40),
//! listening, and handed to QEMU at the number its command line says, as
//! libvirt hands QEMU its monitor. So a client connects the moment QEMU is
//! started: its connection waits in the socket's backlog until QEMU, once
//! it is up, accepts it, and nobody waits for a socket to appear -- there
//! is no event the kernel gives for that, and nothing to wait for now.
//! This process keeps no copy: once QEMU has ended, a connection is
//! refused, and one QEMU never accepted is reset, as a read of it says.
//! As QEMU took away a socket it made itself when it ended, the sockets
//! made for it are taken away when its [`Hypervisor`] goes.
//!
//! ## Exactly what it is given
//!
//! QEMU is started by `pidfd_spawn(3)` (decision 0139), here: its standard
//! input and output `/dev/null`, its standard error the file it is given, each
//! socket it serves at its number, and no other descriptor of this
//! process's; in the machine's directory, which every other socket of the
//! machine is named in; with the environment it is given; never along
//! `PATH`. The pidfd it is held by names it for as long as it is open, and
//! is ready to read the moment it ends: the kernel's word, which a wait on
//! it -- [`crate::serial::Log::until`], `atomos_syscall::process::pidfd_ended_by`
//! -- blocks for.
//!
//! ## Its logs made empty
//!
//! QEMU is told to append to its serial line's log and to each port's
//! ([`super::Port::log`], [`Machine::arguments`]), and each is made empty
//! here before QEMU starts: what follows a log
//! ([`crate::serial`]) opens the file QEMU writes, and reads on from where
//! it was, which no truncation by QEMU moves under it.

use std::ffi::{CStr, CString, OsString};
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use atomos_syscall::process::{ChildStatus, pidfd_open, pidfd_send_signal, waitid_pidfd};
use atomos_syscall::spawn::Descriptor;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, Signal, WaitIdOptions};

use super::{Error, Machine, QEMU, QEMU_PACKAGE, Serial};
use crate::directory::Directory;

/// Why QEMU was not started on a machine.
#[derive(Debug, thiserror::Error)]
pub enum Unstarted {
    /// The machine cannot be told to QEMU.
    #[error(transparent)]
    Told(#[from] Error),
    /// A file it is started on could not be opened or made: its directory,
    /// its serial line's log, a socket it serves, `/dev/null`, or what the
    /// kernel says of its process.
    #[error("{}: {why}", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// What the system said.
        why: std::io::Error,
    },
    /// A word of its command line or its environment holds a zero byte,
    /// which no C string it is handed carries.
    #[error("{word:?} holds a zero byte, and QEMU is handed every word as a C string")]
    Zero {
        /// The word, as text.
        word: String,
    },
    /// QEMU did not start.
    #[error("starting {QEMU}: {why}")]
    Unspawned {
        /// What the C library answered: [`Errno::NOENT`] where QEMU is not
        /// installed, or the machine's directory is not there.
        why: Errno,
    },
}

/// QEMU running a machine, or a process standing for it, held by its pidfd:
/// killed and reaped when this is dropped, however its holder ended -- a
/// machine left running holds its memory until somebody notices -- and the
/// sockets made for it taken away.
#[derive(Debug)]
pub struct Hypervisor {
    /// Its pidfd.
    process: OwnedFd,
    /// Its process's ID.
    pid: u32,
    /// How it ended, once it was reaped.
    ended: Option<ChildStatus>,
    /// The sockets made for it, taken away after it -- a field's drop
    /// follows [`Drop::drop`]'s.
    _sockets: Option<Sockets>,
}

/// The sockets made for a QEMU, in the directory it is started in, held so
/// that their names reach them: each taken away when this is dropped -- the
/// QEMU ended, or never started.
#[derive(Debug)]
struct Sockets {
    directory: Directory,
    made: Vec<PathBuf>,
}

impl Drop for Sockets {
    fn drop(&mut self) {
        for socket in &self.made {
            if let Ok(address) = self.directory.address(socket) {
                let _ = std::fs::remove_file(address);
            }
        }
    }
}

/// Why no machine can be started here for want of QEMU: its program is
/// not where Debian's `qemu-system-x86` installs it, said as every program
/// a machine needs is said by the side that starts it; nothing where it is.
/// That side is handed no name of QEMU's to start it by otherwise:
///
/// ```compile_fail,E0603
/// let _ = atomos_qemu::machine::QEMU;
/// ```
#[must_use]
pub fn uninstalled() -> Option<String> {
    absent(Path::new(QEMU))
}

/// Why `program`, QEMU, is not there: it is no file.
fn absent(program: &Path) -> Option<String> {
    (!program.is_file()).then(|| {
        format!(
            "{} is not there: Debian's {QEMU_PACKAGE} installs it",
            program.display()
        )
    })
}

/// The call that starts a program with exactly the descriptors it is
/// handed, in a directory, and answers a pidfd of it: `pidfd_spawn(3)`, as
/// `atomos_syscall::spawn::pidfd_spawn` makes it, which [`Machine::started`]
/// hands [`Machine::spawned`] -- or the tests' stand-in for it. No other
/// module hands one in: the start is this one's.
type Starter =
    fn(&CStr, &[&CStr], &[&CStr], &[Descriptor<'_>], Option<&CStr>) -> Result<OwnedFd, Errno>;

impl Machine {
    /// QEMU started on this machine, as the module says: its logs made
    /// empty, every socket it serves made and listening, and QEMU
    /// started in the machine's directory with `environment`, told what
    /// [`Self::arguments`] says, `/dev/null` its standard input and output
    /// and `errors` its standard error, with exactly the descriptors those
    /// are. What the side that starts it writes first -- the variables, a
    /// bench's table, the TPM's state -- is written; its TPM runs.
    ///
    /// # Errors
    ///
    /// [`Unstarted`]: the machine cannot be told to QEMU, a file it is
    /// started on cannot be made or opened -- a socket's name is taken by
    /// what is no socket, say -- a word holds a zero byte, or QEMU did not
    /// start. Nothing is left running, and no socket made for it.
    #[expect(
        clippy::disallowed_methods,
        reason = "the one start of a machine's QEMU, atomos test's (§15.9) and the harness's, with exactly the sockets it serves handed to it (ci/owners.tsv, roadmap M0.265)"
    )]
    pub fn started(
        &self,
        environment: impl IntoIterator<Item = (OsString, OsString)>,
        errors: impl AsFd,
    ) -> Result<Hypervisor, Unstarted> {
        self.spawned(atomos_syscall::spawn::pidfd_spawn, environment, errors)
    }

    /// [`Self::started`] by `start`: `pidfd_spawn(3)` itself, or the tests'
    /// stand-in for it.
    fn spawned(
        &self,
        start: Starter,
        environment: impl IntoIterator<Item = (OsString, OsString)>,
        errors: impl AsFd,
    ) -> Result<Hypervisor, Unstarted> {
        let (told, served) = self.told()?;
        let file = |path: &Path| {
            let path = path.to_owned();
            move |why| Unstarted::File { path, why }
        };
        let directory = Directory::open(&self.directory).map_err(file(&self.directory))?;
        let log = match &self.serial {
            Serial::Logged { log } | Serial::Socket { log, .. } => log,
        };
        for log in
            std::iter::once(log).chain(self.ports.iter().filter_map(|port| port.log.as_ref()))
        {
            File::create(log).map_err(file(log))?;
        }
        let mut sockets = Sockets {
            directory,
            made: Vec::with_capacity(served.len()),
        };
        let mut listening: Vec<UnixListener> = Vec::with_capacity(served.len());
        for served in &served {
            listening
                .push(listened(&sockets.directory, &served.socket).map_err(file(&served.socket))?);
            sockets.made.push(served.socket.clone());
        }
        let null = Path::new("/dev/null");
        let null = File::options()
            .read(true)
            .write(true)
            .open(null)
            .map_err(file(null))?;
        let words = |words: Vec<OsString>| -> Result<Vec<CString>, Unstarted> {
            words.into_iter().map(c_string).collect()
        };
        let program = c_string(OsString::from(QEMU))?;
        let arguments: Vec<CString> = words(
            std::iter::once(OsString::from(QEMU))
                .chain(told.into_iter().map(OsString::from))
                .collect(),
        )?;
        let environment: Vec<CString> = words(
            environment
                .into_iter()
                .map(|(name, value)| {
                    let mut variable = name;
                    variable.push("=");
                    variable.push(value);
                    variable
                })
                .collect(),
        )?;
        let at = c_string(self.directory.clone().into_os_string())?;
        let mut descriptors = vec![
            Descriptor {
                source: null.as_fd(),
                number: 0,
            },
            Descriptor {
                source: null.as_fd(),
                number: 1,
            },
            Descriptor {
                source: errors.as_fd(),
                number: 2,
            },
        ];
        descriptors.extend(
            listening
                .iter()
                .zip(&served)
                .map(|(listener, served)| Descriptor {
                    source: listener.as_fd(),
                    number: served.number,
                }),
        );
        let process = start(
            &program,
            &arguments.iter().map(CString::as_c_str).collect::<Vec<_>>(),
            &environment
                .iter()
                .map(CString::as_c_str)
                .collect::<Vec<_>>(),
            &descriptors,
            Some(&at),
        )
        .map_err(|why| Unstarted::Unspawned { why })?;
        // QEMU holds the sockets now, and this process none: once it has
        // ended, a connection is refused rather than left waiting.
        drop(listening);
        let mut hypervisor = Hypervisor {
            process,
            pid: 0,
            ended: None,
            _sockets: Some(sockets),
        };
        let information = format!("/proc/self/fdinfo/{}", hypervisor.process.as_raw_fd());
        // Where its ID cannot be read, the hypervisor is dropped: killed and
        // reaped.
        hypervisor.pid = process_of(&information).map_err(file(Path::new(&information)))?;
        Ok(hypervisor)
    }
}

/// `word` as the C string it is handed as.
///
/// # Errors
///
/// [`Unstarted::Zero`] where it holds a zero byte.
fn c_string(word: OsString) -> Result<CString, Unstarted> {
    CString::new(word.into_vec()).map_err(|error| Unstarted::Zero {
        word: String::from_utf8_lossy(&error.into_vec()).into_owned(),
    })
}

/// A socket QEMU serves, at `socket` in `directory`: a socket an earlier
/// machine left at its name taken away, and bound and listening there,
/// reached through the directory's descriptor.
///
/// # Errors
///
/// Its name has no address, is taken by what is no socket -- a file or a
/// directory, refused and left as it is -- or what is at it cannot be
/// taken away, or it cannot be bound.
fn listened(directory: &Directory, socket: &Path) -> Result<UnixListener, std::io::Error> {
    use std::os::unix::fs::FileTypeExt as _;

    let address = directory.address(socket)?;
    match std::fs::symlink_metadata(&address) {
        Ok(left) if left.file_type().is_socket() => std::fs::remove_file(&address)?,
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "its name is taken by what is no socket",
            ));
        }
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        Err(_) => {}
    }
    UnixListener::bind(&address)
}

/// The ID of the process a pidfd names, from its `information` in procfs:
/// its `Pid:` line (`proc_pid_fdinfo(5)`).
///
/// # Errors
///
/// It cannot be read, or names no process.
fn process_of(information: &str) -> Result<u32, std::io::Error> {
    let text = std::fs::read_to_string(information)?;
    pid_in(&text).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("no process named in {text:?}"),
        )
    })
}

/// The ID a pidfd's information says, on its `Pid:` line: none where there
/// is none, or it is `-1` -- reaped -- or `0` -- of another namespace.
fn pid_in(information: &str) -> Option<u32> {
    information
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|pid| pid.trim().parse::<u32>().ok())
        .filter(|pid| *pid > 0)
}

impl Hypervisor {
    /// A child this process started otherwise, held as QEMU is -- a test's
    /// process standing for QEMU: its pidfd opened while it is unreaped, so
    /// that it names that child whatever reuses its ID later.
    ///
    /// # Errors
    ///
    /// What the kernel answered to `pidfd_open(2)`; [`Errno::INVAL`] for an
    /// ID no process has.
    pub fn adopted(child: std::process::Child) -> Result<Self, Errno> {
        let id = child.id();
        let pid = Pid::from_child(id).ok_or(Errno::INVAL)?;
        let process = pidfd_open(pid, atomos_syscall::process::PidfdFlags::empty())?;
        // Held by its pidfd from here on: the standard library's handle,
        // which reaps nothing when it is dropped, is let go.
        drop(child);
        Ok(Self {
            process,
            pid: id,
            ended: None,
            _sockets: None,
        })
    }

    /// Its process's ID.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// How it ended, reaped the first time it is seen ended; none while it
    /// runs. Asked without waiting: a wait for its end is a wait on its
    /// pidfd ([`AsFd`]).
    ///
    /// # Errors
    ///
    /// What the kernel answered to `waitid(2)`.
    pub fn ended(&mut self) -> Result<Option<ChildStatus>, Errno> {
        if self.ended.is_none() {
            self.ended =
                waitid_pidfd(&self.process, WaitIdOptions::EXITED | WaitIdOptions::NOHANG)?;
        }
        Ok(self.ended)
    }

    /// Killed, where it still runs, and reaped: gone, whatever it was doing.
    /// Once done, done again is nothing.
    pub fn stopped(&mut self) {
        if self.ended.is_some() {
            return;
        }
        // Where it has ended already, there is no process to kill, and the
        // wait below reaps it.
        let _ = pidfd_send_signal(&self.process, Signal::KILL);
        // Reaped, the wait asked again where a signal ends it; where it is
        // not this process's child to reap, there is nothing left to do.
        self.ended = atomos_syscall::io::retry_on_intr(|| {
            waitid_pidfd(&self.process, WaitIdOptions::EXITED)
        })
        .ok()
        .flatten();
    }
}

impl AsFd for Hypervisor {
    /// Its pidfd: ready to read once it has ended.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.process.as_fd()
    }
}

impl Drop for Hypervisor {
    /// [`Hypervisor::stopped`]; the sockets made for it go after.
    fn drop(&mut self) {
        self.stopped();
    }
}

/// A test's processes: what the module's other tests, and the serial line's,
/// stand QEMU's end by.
#[cfg(test)]
pub(crate) mod tests {
    use std::ffi::OsString;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use atomos_syscall::process::{ChildStatus, pidfd_ended_by};
    use atomos_syscall::spawn::{Descriptor, pidfd_spawn};
    use atomos_syscall_process::process::Signal;

    use super::{
        Hypervisor, QEMU, Sockets, Unstarted, absent, c_string, listened, pid_in, process_of,
        uninstalled,
    };
    use crate::directory::Directory;
    use crate::machine::{Machine, Network, Port, Serial, Served, TESTD_PORT};

    /// How long a wait that its event ends is given at the most: far beyond
    /// the moment the event comes (the harness's category, §5d rule 35).
    fn bound() -> Duration {
        atomos_testkit::timeout::Timeout::Answer.duration()
    }

    /// A child of the test's own that runs `script` in `sh`, held as QEMU
    /// is: started with nothing but `/dev/null` as its standard streams.
    #[expect(
        clippy::disallowed_methods,
        reason = "the tests start the children whose ends they hold as QEMU's (ci/owners.tsv)"
    )]
    pub(crate) fn running(script: &std::ffi::CStr) -> Hypervisor {
        let null = std::fs::File::options()
            .read(true)
            .write(true)
            .open("/dev/null")
            .expect("/dev/null");
        let process = pidfd_spawn(
            c"/bin/sh",
            &[c"sh", c"-c", script],
            &[],
            &(0..3)
                .map(|number| Descriptor {
                    source: null.as_fd(),
                    number,
                })
                .collect::<Vec<_>>(),
            None,
        )
        .expect("sh runs");
        Hypervisor {
            process,
            pid: 0,
            ended: None,
            _sockets: None,
        }
    }

    /// Fault injection, oracle `proc_pid_fdinfo(5)`: a process's ID is the
    /// number of the `Pid:` line, and a line that names none -- reaped
    /// (`-1`), of another namespace (`0`), no number, or none at all -- is
    /// none.
    #[test]
    fn a_process_is_named_by_its_pid_line_and_by_nothing_else() {
        assert_eq!(
            pid_in("pos:\t0\nflags:\t02000002\nPid:\t4242\nNSpid:\t4242\n"),
            Some(4242)
        );
        for none in ["Pid:\t-1\n", "Pid:\t0\n", "Pid:\tsoon\n", "flags:\t0\n", ""] {
            assert_eq!(pid_in(none), None, "{none:?}");
        }
        let refused = super::process_of("/nonexistent/fdinfo/3").expect_err("nothing there");
        assert_eq!(refused.kind(), std::io::ErrorKind::NotFound);
    }

    /// State transition, oracle `waitid(2)`: a hypervisor runs -- no end
    /// said --, is stopped -- killed and reaped, its end said by the signal
    /// --, and stopped again, which is nothing; one that ended by itself is
    /// reaped once with its code, and its pidfd ready the moment it ended.
    #[test]
    fn a_hypervisor_runs_until_it_is_stopped_or_ends_and_says_how() {
        let mut sleeping = running(c"exec sleep 600");
        assert_eq!(sleeping.ended(), Ok(None));
        sleeping.stopped();
        assert_eq!(
            sleeping.ended(),
            Ok(Some(ChildStatus::Killed(Signal::KILL)))
        );
        sleeping.stopped();
        assert_eq!(
            sleeping.ended(),
            Ok(Some(ChildStatus::Killed(Signal::KILL)))
        );
        let mut ending = running(c"exit 3");
        let began = Instant::now();
        assert_eq!(pidfd_ended_by(&ending, began + bound()), Ok(true));
        assert!(began.elapsed() < bound(), "woken by the end, not the bound");
        assert_eq!(ending.ended(), Ok(Some(ChildStatus::Exited(3))));
        assert_eq!(
            ending.ended(),
            Ok(Some(ChildStatus::Exited(3))),
            "said again"
        );
        // Stopped once it ended: nothing killed, its end kept.
        ending.stopped();
        assert_eq!(ending.ended(), Ok(Some(ChildStatus::Exited(3))));
    }

    /// Boundary values of the words QEMU is handed: a word with no zero is
    /// its C string, and one with a zero is refused, naming it.
    #[test]
    fn a_word_with_a_zero_byte_is_refused_naming_it() {
        assert_eq!(
            c_string(OsString::from("HOME=/home/a b"))
                .expect("a C string")
                .as_bytes(),
            b"HOME=/home/a b"
        );
        let refused = c_string(OsString::from("A=\0b")).expect_err("a zero");
        assert_eq!(
            refused.to_string(),
            "\"A=\\0b\" holds a zero byte, and QEMU is handed every word as a C string"
        );
    }

    /// The machine of a test's own in `at`: its serial line logged there,
    /// QMP and a port served there, every other path below it, and no TPM.
    fn machine_in(at: &Path) -> Machine {
        Machine {
            directory: at.to_owned(),
            variables: at.join("vars.fd"),
            tpm: None,
            serial: Serial::Logged {
                log: at.join("serial.log"),
            },
            monitor: at.join("qmp.sock"),
            ports: vec![Port {
                name: TESTD_PORT.to_owned(),
                socket: at.join("asked.sock"),
                log: None,
            }],
            ..crate::machine::tests::bare()
        }
    }

    /// Interface test, oracle `unix(7)`: a socket made and listening before
    /// anyone accepts is connected to at once -- the connection waits in its
    /// backlog -- and what its server says, once it accepts on the
    /// descriptor it is handed, is heard; a socket an earlier machine left
    /// at its name is taken away first, a name taken by a file is refused
    /// and the file left, and a name with no address is refused.
    #[test]
    fn a_served_socket_is_connected_to_at_once_and_heard_once_its_server_accepts() {
        let (_temporary, deep) = crate::directory::tests::deep();
        let directory = Directory::open(&deep).expect("opened");
        let socket = deep.join("beside/qmp.sock");
        let address = directory.address(&socket).expect("an address");
        drop(std::os::unix::net::UnixListener::bind(&address).expect("an earlier machine's"));
        let file = deep.join("beside/serial.sock");
        std::fs::write(&file, b"a file of its own").expect("written");
        assert_eq!(
            listened(&directory, &file).expect_err("no socket").kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&file).expect("left"), b"a file of its own");
        let listener = listened(&directory, &socket).expect("listening");
        let began = Instant::now();
        let mut client =
            UnixStream::connect(directory.address(&socket).expect("an address")).expect("at once");
        assert!(began.elapsed() < bound());
        // QEMU's side, played: a thread that accepts on the descriptor it
        // was handed, once it is up, and greets.
        let (up, starting) = std::sync::mpsc::channel::<()>();
        let qemu = std::thread::spawn(move || {
            starting.recv().expect("told to start");
            let (mut stream, _) = listener.accept().expect("accepted");
            stream
                .write_all(b"{\"QMP\": {\"version\": {}}}\n")
                .expect("greeted");
        });
        up.send(()).expect("QEMU's side waits");
        let mut greeting = String::new();
        BufReader::new(&mut client)
            .read_line(&mut greeting)
            .expect("greeted");
        assert_eq!(greeting, "{\"QMP\": {\"version\": {}}}\n");
        qemu.join().expect("QEMU's side");
        let long = deep.join("n".repeat(100));
        assert_eq!(
            listened(&directory, &long).expect_err("no address").kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    /// Requirement: QEMU serves every socket from a descriptor of atomos's,
    /// numbered as its command line says. Technique: interface test of the
    /// numbering; oracle: the arguments themselves -- each socket served is
    /// told by `fd=` with its number, in order from 3, and none by its
    /// path.
    #[test]
    fn every_socket_qemu_serves_is_numbered_as_its_command_line_says() {
        let at = PathBuf::from("/run/m");
        let machine = Machine {
            serial: Serial::Socket {
                socket: at.join("serial.sock"),
                log: at.join("serial.log"),
                listens: true,
            },
            cards: vec![crate::machine::Card {
                network: Network::Stream {
                    socket: at.join("wire.sock"),
                    listens: true,
                },
                ..crate::machine::tests::card("52:54:00:00:00:01", None)
            }],
            ..machine_in(&at)
        };
        let served = machine.served().expect("served");
        assert_eq!(
            served,
            ["serial.sock", "qmp.sock", "wire.sock", "asked.sock"]
                .iter()
                .zip(3..)
                .map(|(name, number)| Served {
                    socket: at.join(name),
                    number,
                })
                .collect::<Vec<_>>()
        );
        let told = machine.arguments().expect("told").join(" ");
        for (said, number) in [
            ("socket,id=serial,fd=", 3),
            ("socket,id=monitor,fd=", 4),
            ("stream,server=on,addr.type=fd,addr.str=", 5),
            ("socket,id=port0,fd=", 6),
        ] {
            assert!(
                told.contains(&format!("{said}{number},")),
                "{said}{number} in {told}"
            );
        }
        for name in ["serial.sock", "qmp.sock", "wire.sock", "asked.sock"] {
            assert!(!told.contains(name), "{name} served by its path: {told}");
        }
    }

    /// A stand-in for QEMU's start, handed to [`Machine::spawned`] in
    /// `pidfd_spawn`'s place: the very call, starting `sh` in QEMU's place, which says on its
    /// standard error where it runs and what its descriptors 3 and 4 are.
    #[expect(
        clippy::disallowed_methods,
        reason = "the tests start the children whose ends they hold as QEMU's (ci/owners.tsv)"
    )]
    fn stand_in(
        _: &std::ffi::CStr,
        _: &[&std::ffi::CStr],
        environment: &[&std::ffi::CStr],
        descriptors: &[Descriptor<'_>],
        directory: Option<&std::ffi::CStr>,
    ) -> Result<std::os::fd::OwnedFd, atomos_syscall_process::Errno> {
        pidfd_spawn(
            c"/bin/sh",
            &[
                c"sh",
                c"-c",
                c"pwd >&2; /usr/bin/readlink /proc/self/fd/3 /proc/self/fd/4 >&2",
            ],
            environment,
            descriptors,
            directory,
        )
    }

    /// State transition, oracle `posix_spawn(3)` and `unix(7)`: a machine
    /// started is started in its directory with each socket it serves
    /// handed at its number, the sockets there while it is held and taken
    /// away once it is let go; its end is seen through its pidfd.
    #[test]
    fn a_machine_started_runs_in_its_directory_with_its_sockets_handed() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let errors = std::fs::File::create(at.join("qemu.log")).expect("its log");
        let mut hypervisor = machine_in(at)
            .spawned(stand_in, std::iter::empty(), &errors)
            .expect("started");
        assert!(hypervisor.pid() > 0);
        assert!(
            pidfd_ended_by(&hypervisor, Instant::now() + bound()).expect("waited"),
            "it ended"
        );
        assert_eq!(
            hypervisor.ended().expect("reaped"),
            Some(ChildStatus::Exited(0))
        );
        let said = std::fs::read_to_string(at.join("qemu.log")).expect("its log");
        let mut lines = said.lines();
        assert_eq!(
            lines.next().map(PathBuf::from),
            Some(at.canonicalize().expect("its path"))
        );
        assert!(
            lines.all(|line| line.starts_with("socket:[")),
            "a socket at 3 and 4: {said}"
        );
        assert_eq!(said.lines().count(), 3, "{said}");
        assert!(at.join("qmp.sock").exists() && at.join("asked.sock").exists());
        drop(hypervisor);
        assert!(!at.join("qmp.sock").exists() && !at.join("asked.sock").exists());
    }

    /// Fault injection, oracle `proc_pid_fdinfo(5)`: information that names
    /// no process, or that is not there, is said.
    #[test]
    fn a_pidfd_s_information_that_names_no_process_is_said() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let information = temporary.path().join("fdinfo");
        std::fs::write(&information, "pos:\t0\nPid:\t-1\n").expect("written");
        let path = information.to_str().expect("a path of text");
        assert_eq!(
            process_of(path).expect_err("reaped").kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(
            process_of(&format!("{path}.missing"))
                .expect_err("not there")
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }

    /// Equivalence partitioning, oracle the package's file list: QEMU is
    /// said absent where its program is no file -- not there, or a
    /// directory -- with the package that installs it, and this machine's
    /// QEMU as its file says.
    #[test]
    fn qemu_absent_is_said_with_the_package_that_installs_it() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let there = temporary.path().join("qemu");
        std::fs::write(&there, b"").expect("written");
        assert_eq!(absent(&there), None);
        let gone = temporary.path().join("gone");
        assert_eq!(
            absent(&gone),
            Some(format!(
                "{} is not there: Debian's qemu-system-x86 installs it",
                gone.display()
            ))
        );
        assert!(
            absent(temporary.path()).is_some(),
            "a directory is no program"
        );
        assert_eq!(uninstalled(), absent(Path::new(QEMU)));
    }

    /// Equivalence partitioning of the sockets let go: one in the directory
    /// is taken away, a name with no address there is passed over.
    #[test]
    fn the_sockets_let_go_are_taken_away_and_a_name_with_no_address_passed_over() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let directory = Directory::open(at).expect("opened");
        let _listening = listened(&directory, &at.join("made.sock")).expect("made");
        drop(Sockets {
            directory,
            made: vec![PathBuf::from("/elsewhere/made.sock"), at.join("made.sock")],
        });
        assert!(!at.join("made.sock").exists(), "taken away");
    }

    /// Fault injection: a machine that cannot be told, a directory that is
    /// not there, a socket's name taken by a directory and a word with a
    /// zero byte -- each refused, saying which, before QEMU starts, and no
    /// socket made for it left behind.
    #[test]
    fn a_machine_that_cannot_be_started_is_said_and_leaves_nothing() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let errors = std::fs::File::create(at.join("qemu.log")).expect("its log");
        let refused = |machine: Machine| {
            machine
                .started(std::env::vars_os(), &errors)
                .expect_err("not started")
        };
        let elsewhere = Machine {
            monitor: PathBuf::from("/elsewhere/qmp.sock"),
            ..machine_in(at)
        };
        assert!(matches!(refused(elsewhere), Unstarted::Told(_)));
        let missing = machine_in(&at.join("missing"));
        let Unstarted::File { path, .. } = refused(missing) else {
            panic!("its directory");
        };
        assert_eq!(path, at.join("missing"));
        std::fs::create_dir(at.join("asked.sock")).expect("a directory in its place");
        let Unstarted::File { path, why } = refused(machine_in(at)) else {
            panic!("its port's socket");
        };
        assert_eq!(path, at.join("asked.sock"), "{why}");
        // The log made empty; QMP's socket, made before the port's was
        // refused, taken away again.
        assert_eq!(std::fs::read(at.join("serial.log")).expect("made"), b"");
        assert!(!at.join("qmp.sock").exists(), "no socket left behind");
        std::fs::remove_dir(at.join("asked.sock")).expect("removed");
        let Unstarted::Zero { word } = machine_in(at)
            .started([(OsString::from("A"), OsString::from("\0"))], &errors)
            .expect_err("a zero")
        else {
            panic!("the word with a zero");
        };
        assert_eq!(word, "A=\0");
        // A start the kernel refuses is said with its answer, and the
        // sockets made for it are taken away again.
        let Unstarted::Unspawned { why } = machine_in(at)
            .spawned(
                |_, _, _, _, _| Err(atomos_syscall_process::Errno::NOENT),
                std::iter::empty(),
                &errors,
            )
            .expect_err("not spawned")
        else {
            panic!("the start refused");
        };
        assert_eq!(why, atomos_syscall_process::Errno::NOENT);
        assert!(!at.join("qmp.sock").exists(), "no socket left behind");
    }
}
