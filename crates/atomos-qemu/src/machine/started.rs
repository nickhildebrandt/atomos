// SPDX-License-Identifier: Apache-2.0

//! QEMU started on a machine ([`Machine::started`]) and held while it runs
//! ([`Qemu`]): the one start of a machine's hypervisor, `atomos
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
//! made for it are taken away when its [`Qemu`] goes.
//!
//! ## Exactly what it is given, by the one runner
//!
//! QEMU is started by atomos's one runner
//! (`atomos_syscall_process::supervision`, roadmap M0.502), its start of a
//! program held beside its holder (`Program::start_handed`): by
//! `pidfd_spawn(3)` (decision 0139), its standard input and output
//! `/dev/null`, its standard error the file it is given, each socket it
//! serves at its number, and no other descriptor of this process's; in
//! the machine's directory, which every other socket of the machine is
//! named in; in the environment it is given; never along `PATH`; and in
//! its holder's process group, so that what ends the holder's group --
//! `Ctrl-C` at `atomos test`'s terminal, the CI's end of a test at its
//! bound -- ends QEMU with it. Its pidfd names it for as long as it is
//! open, and is ready to read the moment it ends: the kernel's word, which
//! a wait on it -- [`crate::serial::Log::until`],
//! `atomos_syscall_process::process::ended_by` -- blocks for.
//!
//! ## Its logs made empty
//!
//! QEMU is told to append to its serial line's log and to each port's
//! ([`super::Port::log`], [`Machine::arguments`]), and each is made empty
//! here before QEMU starts: what follows a log
//! ([`crate::serial`]) opens the file QEMU writes, and reads on from where
//! it was, which no truncation by QEMU moves under it.

use std::fs::File;
use std::os::fd::AsFd;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use atomos_syscall_process::spawn::Descriptor;
use atomos_syscall_process::supervision::{Environment, Program, Started};

use super::{Error, Machine, QEMU, QEMU_PACKAGE, Serial};
use crate::directory::Directory;

/// Why QEMU was not started on a machine.
#[derive(Debug, thiserror::Error)]
pub enum Unstarted {
    /// The machine cannot be told to QEMU.
    #[error(transparent)]
    Told(#[from] Error),
    /// A file it is started on could not be opened or made: its directory,
    /// its serial line's log, a socket it serves, or `/dev/null`.
    #[error("{}: {why}", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// What the system said.
        why: std::io::Error,
    },
    /// QEMU did not start.
    #[error("starting {QEMU}: {why}")]
    Unspawned {
        /// What the runner answered: `ENOENT` where QEMU is not installed,
        /// or the machine's directory is not there; a word of its command
        /// line or its environment that holds a zero byte, which no C
        /// string it is handed carries.
        why: std::io::Error,
    },
}

/// QEMU running a machine, or a process standing for it: its process, held
/// by the one runner beside its holder -- killed and reaped when this is
/// dropped, however its holder ended, as a machine left running holds its
/// memory until somebody notices -- and the sockets made for it, taken
/// away after it.
#[derive(Debug)]
pub struct Qemu {
    /// Its process.
    process: Started,
    /// The sockets made for it, taken away after it: a struct's fields are
    /// dropped in their order.
    _sockets: Option<Sockets>,
}

impl Qemu {
    /// A process standing for QEMU, held as QEMU is, with no socket made
    /// for it: a test's.
    #[must_use]
    pub fn standing_in(process: Started) -> Self {
        Self {
            process,
            _sockets: None,
        }
    }

    /// Its process: its pidfd to wait on, its ID.
    #[must_use]
    pub fn process(&self) -> &Started {
        &self.process
    }

    /// Its process, to be asked how it ended, or to be ended.
    pub fn process_mut(&mut self) -> &mut Started {
        &mut self.process
    }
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

impl Machine {
    /// QEMU started on this machine, as the module says: its logs made
    /// empty, every socket it serves made and listening, and QEMU
    /// started in the machine's directory in `environment`, told what
    /// [`Self::arguments`] says, `/dev/null` its standard input and output
    /// and `errors` its standard error, with exactly the descriptors those
    /// are. What the side that starts it writes first -- the variables, a
    /// bench's table, the TPM's state -- is written; its TPM runs.
    ///
    /// # Errors
    ///
    /// [`Unstarted`]: the machine cannot be told to QEMU, a file it is
    /// started on cannot be made or opened -- a socket's name is taken by
    /// what is no socket, say -- or QEMU did not start. Nothing is left
    /// running, and no socket made for it.
    pub fn started(&self, environment: Environment, errors: impl AsFd) -> Result<Qemu, Unstarted> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the one start of a machine's QEMU, atomos test's (§15.9) and the harness's, with exactly the sockets it serves handed to it (ci/owners.tsv, roadmap M0.265)"
        )]
        let qemu = Program::new(QEMU, environment);
        self.spawned(qemu, errors)
    }

    /// [`Self::started`] of `program`: QEMU, or the tests' stand-in for it,
    /// told what [`Self::arguments`] says after its own arguments.
    fn spawned(&self, program: Program, errors: impl AsFd) -> Result<Qemu, Unstarted> {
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
        #[expect(
            clippy::disallowed_methods,
            reason = "QEMU held beside its holder with exactly the sockets it serves, by the one runner (ci/owners.tsv, roadmap M0.502)"
        )]
        let process = program
            .args(told)
            .current_dir(&self.directory)
            .start_handed(&descriptors)
            .map_err(|why| Unstarted::Unspawned { why })?;
        // QEMU holds the sockets now, and this process none: once it has
        // ended, a connection is refused rather than left waiting.
        drop(listening);
        Ok(Qemu {
            process,
            _sockets: Some(sockets),
        })
    }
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

/// A test's processes: what the module's other tests, and the serial line's,
/// stand QEMU's end by.
#[cfg(test)]
pub(crate) mod tests {
    use std::ffi::OsString;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use atomos_syscall_process::process::ended_by;
    use atomos_syscall_process::spawn::Descriptor;
    use atomos_syscall_process::supervision::{Environment, Exit, Program, Started};

    use super::{QEMU, Sockets, Unstarted, absent, listened, uninstalled};
    use crate::directory::Directory;
    use crate::machine::{Machine, Network, Port, Serial, Served, TESTD_PORT};

    /// How long a wait that its event ends is given at the most: far beyond
    /// the moment the event comes (the harness's category, §5d rule 35).
    fn bound() -> Duration {
        atomos_testkit::timeout::Timeout::Answer.duration()
    }

    /// `script` run by `sh` in QEMU's place, its arguments after: started
    /// as the testkit starts every program, so that this file's one start
    /// by the runner's `Program::new` is QEMU's (C-OWNERS-1).
    fn shell(script: &str) -> Program {
        atomos_testkit::run::program("/bin/sh").args(["-c", script])
    }

    /// A child of the test's own that runs `script` in `sh`, held as QEMU
    /// is: started with nothing but `/dev/null` as its standard streams.
    #[expect(
        clippy::disallowed_methods,
        reason = "the tests hold a child of their own as QEMU is held (ci/owners.tsv, roadmap M0.502)"
    )]
    pub(crate) fn running(script: &str) -> Started {
        use std::os::fd::AsFd as _;
        let null = std::fs::File::options()
            .read(true)
            .write(true)
            .open("/dev/null")
            .expect("/dev/null");
        shell(script)
            .start_handed(
                &(0..3)
                    .map(|number| Descriptor {
                        source: null.as_fd(),
                        number,
                    })
                    .collect::<Vec<_>>(),
            )
            .expect("sh runs")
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

    /// A stand-in for QEMU, handed to [`Machine::spawned`] in its place:
    /// `sh`, which says on its standard error where it runs and what its
    /// descriptors 3 and 4 are, QEMU's arguments after its script.
    fn stand_in() -> Program {
        shell("pwd >&2; /usr/bin/readlink /proc/self/fd/3 /proc/self/fd/4 >&2")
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
        let mut qemu = machine_in(at)
            .spawned(stand_in(), &errors)
            .expect("started");
        assert!(qemu.process().id().is_some());
        assert!(
            ended_by(
                qemu.process().pidfd().expect("its pidfd"),
                Instant::now() + bound()
            )
            .expect("waited"),
            "it ended"
        );
        assert_eq!(
            qemu.process_mut().exited().expect("reaped"),
            Some(Exit::Code(0))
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
        drop(qemu);
        assert!(!at.join("qmp.sock").exists() && !at.join("asked.sock").exists());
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
                .started(Environment::Machine, &errors)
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
        // A start the runner refuses -- a word with a zero byte, a program
        // that is not there -- is said with its answer, and the sockets made
        // for it are taken away again.
        let Unstarted::Unspawned { why } = machine_in(at)
            .started(
                Environment::only([(OsString::from("A"), OsString::from("\0"))]),
                &errors,
            )
            .expect_err("a zero")
        else {
            panic!("the word with a zero");
        };
        assert_eq!(why.kind(), std::io::ErrorKind::InvalidInput, "{why}");
        assert!(!at.join("qmp.sock").exists(), "no socket left behind");
        let missing = atomos_testkit::run::program("/nonexistent/qemu");
        let Unstarted::Unspawned { why } = machine_in(at)
            .spawned(missing, &errors)
            .expect_err("not spawned")
        else {
            panic!("the start refused");
        };
        assert_eq!(why.kind(), std::io::ErrorKind::NotFound, "{why}");
        assert!(!at.join("qmp.sock").exists(), "no socket left behind");
    }

    /// The full name this test runs under, for its run as the holder.
    const HELD: &str = "machine::started::tests::nothing_of_qemu_or_its_tpm_outlives_a_holder_ended_without_its_drop";

    /// The variable that makes the test's own run the holder, naming the
    /// directory its machine is made in.
    const HOLDER: &str = "ATOMOS_QEMU_HOLDER";

    /// Verifies: REQ-CI-6107. Technique: state-transition. Oracle:
    /// specification (`kill(2)` of a process group; `pidfd_open(2)`).
    /// A holder ended by a signal runs no `Drop`: QEMU, started by its
    /// machine, and a TPM held as the tester holds its own, are in the
    /// holder's process group, so the end of that group -- `Ctrl-C` at a
    /// terminal, the CI's end of a test -- ends both with it, and nothing
    /// of them outlives it. The test runs itself again as the holder, which
    /// says the two IDs and waits; then the holder's group is killed.
    /// Inputs: a holder killed with both held. Decided by: a pidfd of each,
    /// opened while it ran, readable once the group was ended.
    #[test]
    fn nothing_of_qemu_or_its_tpm_outlives_a_holder_ended_without_its_drop() {
        if let Some(at) = std::env::var_os(HOLDER) {
            let at = PathBuf::from(at);
            let errors = std::fs::File::create(at.join("qemu.log")).expect("its log");
            let qemu = machine_in(&at)
                .spawned(shell("exec sleep 600"), &errors)
                .expect("QEMU's stand-in");
            let tpm = running("exec sleep 600");
            // Said on the test's own standard output on a line of its own,
            // after the harness's name of the test.
            println!(
                "\nheld {} {}",
                qemu.process().id().expect("it runs").as_raw_nonzero(),
                tpm.id().expect("it runs").as_raw_nonzero()
            );
            // Ended by the group's end long before; its own end bounded.
            let _ = ended_by(
                qemu.process().pidfd().expect("its pidfd"),
                Instant::now() + bound(),
            );
            return;
        }
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let holder =
            atomos_testkit::run::program(std::env::current_exe().expect("the test's own program"))
                .args([HELD, "--exact", "--nocapture", "--test-threads", "1"])
                .env(HOLDER, temporary.path())
                .merged();
        let mut started = holder
            .start(atomos_syscall_process::supervision::Streams::Piped, |_| {})
            .expect("the holder");
        // Read up to the line that says what it holds -- each read waited
        // for within the bound, every byte before it kept for the failure's
        // message.
        let mut output = started.take_output().expect("its output");
        let deadline = Instant::now() + bound();
        let mut said = Vec::new();
        let line = loop {
            if let Some(held) = String::from_utf8_lossy(&said)
                .lines()
                .find_map(|line| line.strip_prefix("held "))
                .filter(|_| said.ends_with(b"\n"))
            {
                break held.to_owned();
            }
            {
                use std::os::fd::AsFd as _;
                let mut asked = [atomos_syscall_process::event::PollFd::readable(
                    output.as_fd(),
                )];
                let ready = atomos_syscall_process::event::poll_until(&mut asked, Some(deadline))
                    .expect("polled");
                assert!(
                    ready > 0,
                    "the holder said nothing it holds within its bound:\n{}",
                    String::from_utf8_lossy(&said)
                );
            }
            let mut chunk = [0; 4096];
            let read = std::io::Read::read(&mut output, &mut chunk).expect("read");
            assert!(
                read > 0,
                "the holder ended saying nothing it holds:\n{}",
                String::from_utf8_lossy(&said)
            );
            said.extend_from_slice(&chunk[..read]);
        };
        let held: Vec<_> = line
            .split(' ')
            .map(|id| {
                let pid = id
                    .parse()
                    .ok()
                    .and_then(atomos_syscall_process::process::Pid::from_raw)
                    .expect("an ID");
                atomos_syscall_process::process::pidfd_open(pid, 0).expect("it runs")
            })
            .collect();
        assert_eq!(held.len(), 2, "{line}");
        // The end the CI gives a test's group: no `Drop` of the holder's runs.
        started.kill();
        let _ = started.waited();
        for pidfd in &held {
            use std::os::fd::AsFd as _;
            assert_eq!(
                ended_by(pidfd.as_fd(), Instant::now() + bound()),
                Ok(true),
                "{line}: held in the holder's group, ended with it"
            );
        }
    }
}
