// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The GNU make jobserver a process is handed, as its environment names
//! it: read once for the CI's driver, whose runner draws its programs'
//! cores from the run's (decision 0200), and for the engine, whose recipes'
//! builds share one (roadmap M15.122).
//!
//! GNU make's manual, "Sharing Job Slots with GNU make": the jobserver is
//! named in `MAKEFLAGS` by `--jobserver-auth=`, a pipe's two ends by their
//! numbers (`R,W`) or, since make 4.4, a named pipe by its path
//! (`fifo:PATH`); make before 4.2 named a pipe by `--jobserver-fds=`. A
//! token is a byte read from it, given back by writing the byte again; every
//! client runs one job without a token, its own.
//!
//! **The run's own, by one path ([`Server`]).** The CI's driver makes its
//! run's jobserver in the named form alone: a named pipe, mode `0600`, in a
//! directory of the run's own, mode `0700` ([`TemporaryDirectory`]), named
//! to every program the run starts by `--jobserver-auth=fifo:PATH`
//! ([`Server::configure`]). A recipe's build finds a jobserver by one path,
//! which only a named pipe has (roadmap M15.122), and no descriptor is
//! handed through an `exec`: a client opens the pipe by its name. The
//! directory is removed, with the pipe, when the server is dropped -- as a
//! run ends, the signals it notes among its ways out; a run that is killed
//! leaves it in the run's own directory, which goes with the run. A
//! client that holds the pipe open keeps it past that: the tokens in it
//! stay the clients'.

use std::ffi::CString;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::file::{At, mknodat, openat};
use crate::temporary::TemporaryDirectory;

/// The variables a jobserver is named in, in the order a client reads
/// them: cargo's, then make's.
pub const VARIABLES: [&str; 3] = ["CARGO_MAKEFLAGS", "MAKEFLAGS", "MFLAGS"];

/// Where a jobserver is, as its variable names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Named {
    /// A pipe whose two ends the process holds, by their numbers.
    Pipe {
        /// The end its tokens are read from.
        read: i32,
        /// The end they are given back to.
        write: i32,
    },
    /// A named pipe, by its path.
    Fifo(PathBuf),
}

/// The jobserver `flags` name -- the value of a variable of [`VARIABLES`]
/// -- by its last `--jobserver-auth=`, or else its last
/// `--jobserver-fds=`, as GNU make reads them; none where neither names
/// one.
#[must_use]
pub fn named(flags: &str) -> Option<Named> {
    let last = |prefix: &str| {
        flags
            .split_ascii_whitespace()
            .filter_map(|word| word.strip_prefix(prefix))
            .next_back()
    };
    let value = last("--jobserver-auth=").or_else(|| last("--jobserver-fds="))?;
    if let Some(path) = value.strip_prefix("fifo:") {
        return (!path.is_empty()).then(|| Named::Fifo(PathBuf::from(path)));
    }
    let (read, write) = value.split_once(',')?;
    Some(Named::Pipe {
        read: read.parse().ok().filter(|end| *end >= 0)?,
        write: write.parse().ok().filter(|end| *end >= 0)?,
    })
}

/// The jobserver `value_of` says the first of [`VARIABLES`] that is set
/// names ([`named`]); none where none is set, or the first set names none.
#[must_use]
pub fn handed(value_of: impl Fn(&str) -> Option<String>) -> Option<Named> {
    VARIABLES
        .iter()
        .find_map(|variable| value_of(variable))
        .as_deref()
        .and_then(named)
}

/// The jobserver this process's environment names ([`handed`]).
#[must_use]
pub fn inherited() -> Option<Named> {
    handed(|variable| std::env::var(variable).ok())
}

/// The prefix of the name of a run's jobserver's directory.
const DIRECTORY: &str = ".jobserver-";

/// The name of the named pipe in its directory.
const FIFO: &str = "jobserver";

/// The byte a token of a run's jobserver is: any byte is one, and a client
/// gives back the byte it took.
const TOKEN: u8 = b'+';

atomos_error::error! {
    /// Why a run's jobserver could not be made.
    #[derive(Debug)]
    pub enum Error {
        /// The directory it is to be made in has a path no flags can name to
        /// every program as it is: one relative to the working directory, which
        /// a program started elsewhere reads elsewhere; one that is no UTF-8,
        /// which a program's variables cannot hold as it is; one with a blank,
        /// at which a word of `MAKEFLAGS` ends.
        #[error(
            "a jobserver cannot be made in {}: its path {why}, and the flags that name it to every \
             program could not name it",
            parent.display()
        )]
        Unnameable {
            /// The directory.
            parent: PathBuf,
            /// What of its path no flags can name.
            why: &'static str,
        },
        /// Its directory could not be made.
        #[error("a jobserver's directory could not be made in {}", parent.display())]
        Directory {
            /// Where.
            parent: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// The named pipe could not be made, opened or given its tokens.
        #[error("a jobserver's named pipe {} could not be made and given its tokens", path.display())]
        Made {
            /// The pipe.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
    }
}

/// A run's jobserver of GNU make 4.4's named form: a named pipe of
/// `count` tokens in a directory of its own, both removed when it is
/// dropped.
#[derive(Debug)]
pub struct Server {
    /// The pipe, as this machine names it.
    path: PathBuf,
    /// The pipe, open for reading and writing without waiting, shared with
    /// every token taken: a token held past the server is still given
    /// back.
    fifo: Arc<File>,
    /// Its directory, removed with the pipe in it when it is dropped.
    _directory: TemporaryDirectory,
}

/// A wait for a [`Server`]'s tokens, as its maker waits on a thread of its
/// own: a descriptor of the pipe of its own that waits in its read, as
/// cargo's and make's clients wait for theirs, so that the maker takes its
/// turn among them for each token given back -- the kernel wakes a pipe's
/// waiting readers one at a time -- rather than find it taken whenever it
/// looks.
#[derive(Debug)]
pub struct Waiter {
    /// The pipe, opened for reading and writing, and waiting in a read.
    reading: File,
    /// The server's descriptor of the pipe, which a token is given back to.
    fifo: Arc<File>,
}

impl Waiter {
    /// A token, waited for until one is in the pipe.
    ///
    /// # Errors
    ///
    /// What the pipe answered the read with.
    pub fn take(&self) -> Result<Token, std::io::Error> {
        let mut byte = [0_u8; 1];
        (&self.reading).read_exact(&mut byte)?;
        Ok(Token {
            fifo: Arc::clone(&self.fifo),
            byte: byte[0],
        })
    }
}

/// A token of a [`Server`]'s, taken by its maker: given back, as the byte
/// it was read as, when it is dropped.
#[derive(Debug)]
#[must_use = "a token is given back as soon as it is dropped"]
pub struct Token {
    /// The pipe it is given back to.
    fifo: Arc<File>,
    /// The byte read.
    byte: u8,
}

impl Drop for Token {
    fn drop(&mut self) {
        // A pipe's room, 64 KiB, is far past any count of tokens, and the
        // server holds it open for reading: the write does not fail but
        // with the pipe itself, and then nothing is left to give it to.
        let _ = (&*self.fifo).write_all(&[self.byte]);
    }
}

impl Server {
    /// A jobserver of `count` tokens, made in a directory of its own in
    /// `parent`.
    ///
    /// # Errors
    ///
    /// [`Error::Unnameable`] for a `parent` whose path is relative, no
    /// UTF-8 or holds a blank, [`Error::Directory`] where its directory
    /// could not be made, [`Error::Made`] where the pipe could not be made,
    /// opened or filled.
    pub fn new_in(parent: &Path, count: usize) -> Result<Self, Error> {
        let unnameable = |why| {
            Err(Error::Unnameable {
                parent: parent.to_path_buf(),
                why,
            })
        };
        let Some(said) = parent.to_str() else {
            return unnameable("is no UTF-8");
        };
        if !parent.is_absolute() {
            return unnameable("is relative to the working directory");
        }
        if said.contains(|letter: char| letter.is_ascii_whitespace()) {
            return unnameable("holds a blank");
        }
        let directory =
            TemporaryDirectory::new_in(parent, DIRECTORY).map_err(|source| Error::Directory {
                parent: parent.to_path_buf(),
                source,
            })?;
        let path = directory.path().join(FIFO);
        let fifo = filled(&path, count).map_err(|source| Error::Made {
            path: path.clone(),
            source,
        })?;
        Ok(Self {
            path,
            fifo: Arc::new(fifo),
            _directory: directory,
        })
    }

    /// The named pipe, as this machine names it.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The flags that name it to a program, as GNU make 4.4 names its own:
    /// `-j --jobserver-auth=fifo:PATH`.
    #[must_use]
    pub fn flags(&self) -> String {
        format!("-j --jobserver-auth=fifo:{}", self.path.display())
    }

    /// `command` told of it: each of [`VARIABLES`] set to its [`flags`],
    /// so that cargo, make, ninja and every program that reads one of them
    /// draws on it. No descriptor is handed: each opens the pipe by its
    /// name.
    ///
    /// [`flags`]: Server::flags
    pub fn configure(&self, command: &mut std::process::Command) {
        let flags = self.flags();
        for variable in VARIABLES {
            command.env(variable, &flags);
        }
    }

    /// A token where one is in the pipe now; none where none is.
    ///
    /// # Errors
    ///
    /// What the pipe answered a read with, where it is not that it would
    /// wait.
    pub fn try_take(&self) -> Result<Option<Token>, std::io::Error> {
        let mut byte = [0_u8; 1];
        match (&*self.fifo).read(&mut byte) {
            Ok(1) => Ok(Some(Token {
                fifo: Arc::clone(&self.fifo),
                byte: byte[0],
            })),
            Err(error) if !waits(&error) => Err(error),
            // None in the pipe now -- or, as no read of a pipe the server
            // holds open for writing too can, nothing read.
            _ => Ok(None),
        }
    }

    /// A wait for its tokens on a thread of its own ([`Waiter`]).
    ///
    /// # Errors
    ///
    /// What the pipe answered its opening with.
    pub fn waiter(&self) -> Result<Waiter, std::io::Error> {
        let name = CString::new(self.path.as_os_str().as_bytes()).map_err(std::io::Error::other)?;
        let flags = libc::O_RDWR | libc::O_CLOEXEC;
        let reading = File::from(openat(
            At::WorkingDirectory,
            &name,
            flags.cast_unsigned(),
            0,
        )?);
        Ok(Waiter {
            reading,
            fifo: Arc::clone(&self.fifo),
        })
    }
}

/// The named pipe at `path`, made with the mode `0600` less the umask,
/// opened for reading and writing without waiting, with `count` tokens
/// written into it.
fn filled(path: &Path, count: usize) -> Result<File, std::io::Error> {
    let name = CString::new(path.as_os_str().as_bytes()).map_err(std::io::Error::other)?;
    mknodat(At::WorkingDirectory, &name, libc::S_IFIFO | 0o600, 0)?;
    let flags = libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let fifo = File::from(openat(
        At::WorkingDirectory,
        &name,
        flags.cast_unsigned(),
        0,
    )?);
    (&fifo).write_all(&vec![TOKEN; count])?;
    Ok(fifo)
}

/// Whether a read that failed with `error` only found nothing yet: no byte
/// in the pipe, or a signal before one came.
fn waits(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};

    use super::{Error, Named, Server, VARIABLES, filled, handed, inherited, named};

    /// The tokens `server` hands out now, taken and held.
    fn drained(server: &Server) -> Vec<super::Token> {
        std::iter::from_fn(|| server.try_take().expect("read")).collect()
    }

    /// Verifies: REQ-CI-663. Technique: state transition of a run's
    /// jobserver -- made, its tokens taken until none is left, given back
    /// as they are dropped, dropped itself. Oracle: GNU make's manual,
    /// "Sharing Job Slots with GNU make" (the named form a client reads, a
    /// token a byte); the file system read back by std: a named pipe of
    /// mode `0600` alone in a directory of mode `0700`, both gone with it.
    #[test]
    fn a_run_s_jobserver_is_a_named_pipe_of_its_tokens_in_a_directory_of_its_own() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let server = Server::new_in(scratch.path(), 3).expect("made");
        let path = server.path().to_path_buf();
        let directory = path.parent().expect("its directory").to_path_buf();
        assert_eq!(directory.parent(), Some(scratch.path()));
        let name = directory.file_name().expect("named").to_string_lossy();
        assert!(name.starts_with(".jobserver-"), "{name}");
        let kind = std::fs::symlink_metadata(&path).expect("there");
        assert!(kind.file_type().is_fifo());
        assert_eq!(kind.permissions().mode() & 0o7777, 0o600);
        let made = std::fs::metadata(&directory).expect("there");
        assert_eq!(made.permissions().mode() & 0o7777, 0o700);
        let inside: Vec<_> = std::fs::read_dir(&directory)
            .expect("listed")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert_eq!(inside, ["jobserver"]);
        assert_eq!(
            named(&server.flags()),
            Some(Named::Fifo(path.clone())),
            "{}",
            server.flags()
        );
        assert!(server.flags().starts_with("-j "), "{}", server.flags());
        let held = drained(&server);
        assert_eq!(held.len(), 3, "the tokens it was made with");
        assert!(server.try_take().expect("read").is_none(), "none left");
        drop(held);
        assert_eq!(
            drained(&server).len(),
            3,
            "each given back as it is dropped"
        );
        drop(server);
        assert!(!directory.exists(), "its directory goes with it");
    }

    /// Verifies: REQ-CI-663. Technique: state transition of a wait -- a
    /// waiter on a thread of its own, every token held elsewhere, then one
    /// given back. Oracle: pipe(7) -- a read waits until a byte is written;
    /// the token it took is given back as it is dropped.
    #[test]
    fn a_waiter_takes_the_token_given_back_while_it_waits() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let server = Server::new_in(scratch.path(), 1).expect("made");
        let held = server.try_take().expect("read").expect("the one token");
        let waiter = server.waiter().expect("opened");
        let (handing, handed_over) = std::sync::mpsc::channel();
        let waiting = std::thread::spawn(move || {
            handing.send(waiter.take().expect("read")).expect("told");
        });
        drop(held);
        let token = handed_over
            .recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
            .expect("the token given back, taken by the waiter");
        waiting.join().expect("the waiter ended");
        assert!(
            server.try_take().expect("read").is_none(),
            "the waiter holds it"
        );
        drop(token);
        assert!(server.try_take().expect("read").is_some(), "given back");
    }

    /// Verifies: REQ-CI-663. Technique: example -- a program started as the
    /// run starts its programs, which opens the pipe by the name its
    /// variables say and takes a token, and one that ends by `SIGKILL`
    /// after it took one; a client that opened the pipe before the server
    /// was dropped. Oracle: GNU make's manual -- every variable names the
    /// named form, and a token is the byte a client reads; pipe(7) and
    /// fifo(7) -- a byte read is out of the pipe until it is written
    /// again, so a client killed before it gives its token back takes it
    /// with it; a pipe lives while a descriptor of it is open, its name
    /// gone or not.
    #[test]
    fn a_program_finds_the_jobserver_by_its_name_and_a_killed_holder_keeps_its_token() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let server = Server::new_in(scratch.path(), 4).expect("made");
        let mut command = atomos_testkit::run::command("/bin/sh");
        command.args([
            "-c",
            "printf '%s|%s|%s\\n' \"$CARGO_MAKEFLAGS\" \"$MAKEFLAGS\" \"$MFLAGS\"; \
             path=${MAKEFLAGS##*fifo:}; exec 3<>\"$path\"; head -c 1 <&3; echo; kill -KILL $$",
        ]);
        server.configure(&mut command);
        let out = command.output().expect("ran");
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&out.status),
            Some(libc::SIGKILL),
            "{out:?}"
        );
        let flags = server.flags();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("{flags}|{flags}|{flags}\n+\n"),
            "each variable names it, and a token is read by its name"
        );
        assert_eq!(
            drained(&server).len(),
            3,
            "the token the killed one took is gone"
        );
        let client = std::fs::File::options()
            .read(true)
            .write(true)
            .open(server.path())
            .expect("opened by its name");
        let token = server.try_take().expect("read").expect("one");
        let directory = server.path().parent().expect("its directory").to_path_buf();
        drop(server);
        assert!(!directory.exists());
        drop(token);
        let mut back = [0_u8; 1];
        std::io::Read::read_exact(&mut &client, &mut back).expect("the client reads it still");
        assert_eq!(&back, b"+");
    }

    /// Verifies: REQ-CI-663. Technique: fault injection -- a directory whose
    /// path holds a blank, is relative or is no UTF-8, one that is not there, a pipe of more tokens
    /// than a pipe has room for, a name already taken. Oracle: GNU make's
    /// manual (a word of the flags ends at a blank); mkdir(2), mknod(2),
    /// pipe(7) -- each said by what could not be made.
    #[test]
    fn a_jobserver_that_cannot_be_made_is_said_by_what_failed() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let blank = scratch.path().join("a b");
        std::fs::create_dir(&blank).expect("made");
        let relative = std::path::Path::new("target");
        let unnamed = scratch.path().join(std::ffi::OsStr::from_bytes(b"\xff"));
        for (parent, why) in [
            (blank.as_path(), "holds a blank"),
            (relative, "is relative to the working directory"),
            (unnamed.as_path(), "is no UTF-8"),
        ] {
            let refused = Server::new_in(parent, 1).expect_err(why);
            assert!(
                matches!(refused, Error::Unnameable { why: said, .. } if said == why),
                "{refused:?}"
            );
        }
        let refused = Server::new_in(&scratch.path().join("absent"), 1).expect_err("no directory");
        assert!(matches!(refused, Error::Directory { .. }), "{refused:?}");
        let refused = Server::new_in(scratch.path(), 1 << 20).expect_err("past a pipe's room");
        assert!(matches!(refused, Error::Made { .. }), "{refused:?}");
        let taken = scratch.path().join("taken");
        std::fs::write(&taken, "").expect("written");
        assert_eq!(
            filled(&taken, 1).expect_err("taken").kind(),
            std::io::ErrorKind::AlreadyExists
        );
    }

    /// Verifies: REQ-CI-665. Technique: equivalence partitioning of the
    /// flags' forms -- a pipe by `--jobserver-auth=`, by the older
    /// `--jobserver-fds=`, a named pipe, both forms with the last winning,
    /// none, a malformed one. Oracle: GNU make's manual, "Sharing Job
    /// Slots with GNU make" -- the last `--jobserver-auth=` names it.
    #[test]
    fn the_jobserver_is_the_last_the_flags_name() {
        assert_eq!(
            named(" -j --jobserver-fds=3,4 --jobserver-auth=3,4"),
            Some(Named::Pipe { read: 3, write: 4 })
        );
        assert_eq!(
            named("-j --jobserver-fds=5,6"),
            Some(Named::Pipe { read: 5, write: 6 })
        );
        assert_eq!(
            named("--jobserver-auth=3,4 --jobserver-auth=fifo:/run/jobs"),
            Some(Named::Fifo("/run/jobs".into()))
        );
        assert_eq!(
            named("--jobserver-auth=fifo:/run/jobs --jobserver-fds=3,4"),
            Some(Named::Fifo("/run/jobs".into())),
            "the auth form before the older one"
        );
        for none in [
            "",
            "-j8",
            "--jobserver-auth=",
            "--jobserver-auth=fifo:",
            "--jobserver-auth=3",
            "--jobserver-auth=a,4",
            "--jobserver-auth=-1,4",
        ] {
            assert_eq!(named(none), None, "{none:?}");
        }
    }

    /// Verifies: REQ-CI-665. Technique: decision table over which of the
    /// variables are set. Oracle: specification -- the first set of
    /// cargo's, then make's two, names it, and one that names none is no
    /// jobserver even where a later one would name one.
    #[test]
    fn the_jobserver_is_named_by_the_first_variable_set() {
        let of = |set: &'static [(&'static str, &'static str)]| {
            move |variable: &str| {
                set.iter()
                    .find(|(name, _)| *name == variable)
                    .map(|(_, value)| (*value).to_owned())
            }
        };
        assert_eq!(handed(of(&[])), None);
        assert_eq!(
            handed(of(&[
                ("MFLAGS", "--jobserver-auth=5,6"),
                ("MAKEFLAGS", "--jobserver-auth=fifo:/run/jobs"),
            ])),
            Some(Named::Fifo("/run/jobs".into())),
            "make's before its older one"
        );
        assert_eq!(
            handed(of(&[
                ("MAKEFLAGS", "--jobserver-auth=fifo:/run/jobs"),
                ("CARGO_MAKEFLAGS", "--jobserver-auth=3,4"),
            ])),
            Some(Named::Pipe { read: 3, write: 4 }),
            "cargo's first"
        );
        assert_eq!(
            handed(of(&[
                ("CARGO_MAKEFLAGS", "-j8"),
                ("MAKEFLAGS", "--jobserver-auth=fifo:/run/jobs"),
            ])),
            None,
            "the first set names none"
        );
    }

    /// Verifies: REQ-CI-665. Technique: example -- the environment this
    /// test process was started with, whatever it holds. Oracle: the
    /// kernel's record of that environment, `/proc/self/environ` (proc(5)),
    /// read apart from the standard library's: the first of the variables
    /// it holds names the jobserver, or none is.
    #[test]
    fn the_jobserver_inherited_is_the_one_the_process_was_started_with() {
        let environ = std::fs::read("/proc/self/environ").expect("the process's environment");
        let value_of = |variable: &str| {
            environ.split(|byte| *byte == 0).find_map(|entry| {
                let entry = std::str::from_utf8(entry).ok()?;
                let (name, value) = entry.split_once('=')?;
                (name == variable).then(|| value.to_owned())
            })
        };
        let first = VARIABLES.iter().find_map(|variable| value_of(variable));
        assert_eq!(inherited(), first.as_deref().and_then(named));
    }
}
