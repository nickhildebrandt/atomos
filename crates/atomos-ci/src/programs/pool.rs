// SPDX-License-Identifier: Apache-2.0

//! The run's jobserver, as the runner draws its programs' cores from it:
//! one admission pool for every test job's programs and every compiler a
//! cargo of the run starts (decision 0200; docs/ci.md, "One jobserver for
//! the whole run").
//!
//! The driver owns a GNU make jobserver of a token a core, and every
//! program a job starts inherits it, the runner among them: the variables
//! `CARGO_MAKEFLAGS`, `MAKEFLAGS` and `MFLAGS` name it
//! (`--jobserver-auth=<read>,<write>` for a pipe, `fifo:<path>` for a
//! named one). A token is a byte read from it; it is given back by writing
//! the same byte. The runner counts one token as its own, the job's, as
//! every client of a jobserver does; each program it starts needs the cores
//! the machine's history measured it to keep busy, and starts only once the
//! runner holds tokens for all the running programs' and its own, rounded
//! up, beside that one ([`tokens_for`], [`within`]), and where the
//! machine's runnable threads leave room for it. So the programs of two
//! test jobs side by side never start into more than the machine's cores
//! beside the builds and the threaded harnesses: what measurement 0133 saw
//! fail when each runner admitted its programs by the whole machine's load
//! alone. The flakes stage's rounds admit their programs by the same
//! admission ([`Admission`]), the machine's room among it.
//!
//! The pipe is opened anew by its path, `/proc/self/fd/<n>`, each end
//! without waiting ([`atomos_syscall_process::file::OpenHow::READ_WITHOUT_WAITING`],
//! [`atomos_syscall_process::file::OpenHow::WRITE_WITHOUT_WAITING`]), once
//! both are found to be pipes: a token that has not come is no wait -- the
//! runner looks again at its next tick -- and the description the runner
//! inherited stays as every other program of the run shares it. The stage
//! tells the runner to draw on the jobserver its environment names
//! (`--jobserver environment`); one that names none, or one that is no
//! pipe, is refused rather than admitted around (a test's runner, started
//! outside a run, is told `none`). The flakes job is told by the driver
//! that started it (`ATOMOS_CI_JOBSERVER`), and refuses alike.

use std::ffi::CString;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::FileTypeExt as _;
use std::path::PathBuf;
use std::time::Instant;

use atomos_syscall_process::Errno;
use atomos_syscall_process::file::{At, OpenHow, openat2};

use super::schedule::{self, Pending, ROOM};

/// The variables a jobserver is named in, in the order a client reads
/// them: cargo's, then make's.
pub const VARIABLES: [&str; 3] = ["CARGO_MAKEFLAGS", "MAKEFLAGS", "MFLAGS"];

/// Whether variable `name` is withheld from every program the runner
/// starts: one of the jobserver's [`VARIABLES`], whose descriptors are the
/// runner's, or the driver's word that a job draws on the run's jobserver
/// ([`crate::inputs::JOBSERVER`]), which no program the runner starts
/// does -- a test that starts a flakes job of its own would have it refuse
/// for want of the jobserver withheld.
#[must_use]
pub fn withheld(name: &str) -> bool {
    VARIABLES.contains(&name) || name == crate::inputs::JOBSERVER
}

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

/// The most tokens [`tokens_for`] ever counts: more cores than any machine
/// the CI plans for has, so that a need no history can give -- infinite,
/// not a number -- is a count all the same.
pub const MOST: usize = 1 << 16;

/// The tokens programs that need `needs` cores together hold beside the
/// one the runner counts as its own: their cores rounded up, less that
/// one; [`MOST`] at the most.
#[must_use]
pub fn tokens_for(needs: f64) -> usize {
    let mut tokens = 0;
    while tokens < MOST && (needs.is_nan() || needs > cores_of(tokens + 1)) {
        tokens += 1;
    }
    tokens
}

/// The cores `tokens` stand for, as a need is counted.
fn cores_of(tokens: usize) -> f64 {
    f64::from(u32::try_from(tokens).unwrap_or(u32::MAX))
}

/// Which of `chosen`, the needs of the programs the machine's room admits
/// in the order they start, start with `tokens` held beside the runner's
/// own, while programs that need `running` cores together run: each in
/// turn whose need, added to all that start before it, the tokens cover;
/// the first of all where `idle`, no program running, as one always runs.
#[must_use]
pub fn within(chosen: &[f64], running: f64, tokens: usize, idle: bool) -> Vec<usize> {
    let mut held = running;
    let mut started = Vec::new();
    for (index, need) in chosen.iter().enumerate() {
        let first = idle && started.is_empty();
        if first || tokens_for(held + need) <= tokens {
            started.push(index);
            held += need;
        }
    }
    started
}

/// The one admission of the test programs of a run: the runner of the test
/// steps' and the flakes stage's rounds' alike. A program starts only where
/// the machine's room admits it -- its cores less what the running programs
/// need, or less the most threads the machine ran or waited for over the
/// last [`ROOM`], where that is more, so that coverage's and the doc tests'
/// threads, which hold one token each, count at their number
/// ([`schedule::admitted`]) -- and, where the run's jobserver is drawn on,
/// only once its tokens cover what the running programs and it need
/// together ([`within`]). One never measured waits for the one never
/// measured started before it to settle; the first where none runs starts
/// whatever the room and the tokens say, as one always runs.
#[derive(Debug)]
pub struct Admission {
    /// The run's jobserver; none outside a run.
    pool: Option<Pool>,
    /// The machine's runnable threads, as each look saw them, within
    /// [`ROOM`].
    looks: Vec<(Instant, usize)>,
    /// How the machine's runnable threads are looked at.
    look: fn() -> usize,
}

impl Admission {
    /// The admission of a run that draws on `pool`, the machine's threads
    /// looked at as the kernel counts them ([`schedule::runnable_now`]).
    #[must_use]
    pub fn new(pool: Option<Pool>) -> Self {
        Self::looking(pool, schedule::runnable_now)
    }

    /// The admission of a run that draws on `pool`, the machine's threads
    /// looked at by `look`.
    #[must_use]
    pub fn looking(pool: Option<Pool>, look: fn() -> usize) -> Self {
        Self {
            pool,
            looks: Vec::new(),
            look,
        }
    }

    /// The jobserver drawn on, where one is.
    #[must_use]
    pub const fn pool(&self) -> Option<&Pool> {
        self.pool.as_ref()
    }

    /// Which of `waiting`, the programs in the order they wait, start now,
    /// in the order they start, beside running programs that need `held`,
    /// on a machine of `cores`, while fewer than `jobs` run; `settled`,
    /// whether the program never measured started last has settled
    /// ([`schedule::settled`]). Tokens are asked for only where the room
    /// admits a program; those no running or starting program needs are
    /// given back.
    ///
    /// # Errors
    ///
    /// [`Error::Taken`], [`Error::Given`]: the jobserver could not be read
    /// or written.
    pub fn starting(
        &mut self,
        waiting: &[Pending],
        held: &[f64],
        (cores, jobs): (f64, usize),
        settled: bool,
    ) -> Result<Vec<usize>, Error> {
        let now = Instant::now();
        self.looks.push((now, (self.look)()));
        self.looks
            .retain(|(when, _)| now.duration_since(*when) <= ROOM);
        let samples: Vec<usize> = self.looks.iter().map(|(_, threads)| *threads).collect();
        let chosen = schedule::admitted(waiting, held, &samples, cores, jobs, settled);
        match self.pool.as_mut() {
            Some(pool) => {
                let needs: Vec<f64> = waiting.iter().map(|pending| pending.need).collect();
                tokened(pool, &chosen, &needs, held)
            }
            None => Ok(chosen),
        }
    }

    /// Every token held given back, as the programs' loop ends.
    ///
    /// # Errors
    ///
    /// [`Error::Given`]: the jobserver could not be written.
    pub fn ended(&mut self) -> Result<(), Error> {
        match self.pool.as_mut() {
            Some(pool) => pool.given(0),
            None => Ok(()),
        }
    }
}

/// Which of `chosen` -- positions in `needs`, the needs of the programs
/// waiting, which the machine's room admits in the order they start --
/// start with the tokens `pool` holds or is handed now, while programs
/// that need `held` run ([`within`]). Tokens are asked for only
/// where the room admits a program, and kept for the running programs and
/// those admitted that still wait for theirs. The first program of a
/// runner with none running starts whatever it holds, on the runner's own
/// token, as one always runs: its need asks for no token, and it is never
/// topped up while nothing waits, so that one never measured -- which
/// counts as needing the whole machine -- does not draw every token of the
/// run to itself. The rest is given back. The needs are added in the order
/// [`within`] adds them, so that the tokens asked for are the tokens
/// it counts.
///
/// # Errors
///
/// [`Error::Taken`], [`Error::Given`]: the jobserver could not be read or
/// written.
fn tokened(
    pool: &mut Pool,
    chosen: &[usize],
    needs: &[f64],
    held: &[f64],
) -> Result<Vec<usize>, Error> {
    let running: f64 = held.iter().sum();
    let asked: Vec<f64> = chosen.iter().map(|position| needs[*position]).collect();
    let wanted = tokens_for(
        asked
            .iter()
            .skip(usize::from(held.is_empty()))
            .fold(running, |sum, need| sum + need),
    );
    let tokens = if asked.is_empty() {
        pool.held()
    } else {
        pool.taken(wanted)?
    };
    pool.given(wanted)?;
    let starting = within(&asked, running, tokens, held.is_empty());
    Ok(starting.iter().map(|index| chosen[*index]).collect())
}

/// Why the jobserver could not be drawn on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Its end could not be opened.
    #[error("the run's jobserver's {end} end, {path}, could not be opened")]
    Opened {
        /// Which end.
        end: &'static str,
        /// The path it was opened by.
        path: String,
        /// What the kernel answered.
        #[source]
        source: std::io::Error,
    },
    /// An end is no pipe: the number is another file's in this process --
    /// the variable was inherited past the runner that held the pipe --
    /// whose bytes are no tokens and which no token may be written to.
    #[error("the run's jobserver's {end} end, {path}, is no pipe")]
    Unpiped {
        /// Which end.
        end: &'static str,
        /// The path it was opened by.
        path: String,
    },
    /// A token could not be read.
    #[error("a token of the run's jobserver could not be read")]
    Taken(#[source] std::io::Error),
    /// A token could not be given back.
    #[error("a token could not be given back to the run's jobserver")]
    Given(#[source] std::io::Error),
}

/// The run's jobserver, as the runner holds its tokens.
#[derive(Debug)]
pub struct Pool {
    read: File,
    write: File,
    /// The tokens held, each the byte it was read as.
    held: Vec<u8>,
}

impl Pool {
    /// The jobserver the process's environment names, by the first of
    /// [`VARIABLES`] that is set; none where none names one.
    ///
    /// # Errors
    ///
    /// [`Error::Opened`]: the one named could not be opened -- its ends are
    /// not the process's, its pipe is gone.
    pub fn of_environment() -> Result<Option<Self>, Error> {
        let flags = VARIABLES
            .iter()
            .find_map(|variable| std::env::var(variable).ok());
        flags
            .as_deref()
            .and_then(named)
            .map(|named| Self::opened(&named))
            .transpose()
    }

    /// The jobserver `named` says, opened: its reading end anew for
    /// reading without waiting, its writing end for writing.
    ///
    /// # Errors
    ///
    /// [`Error::Opened`], with the end and its path.
    pub fn opened(named: &Named) -> Result<Self, Error> {
        let (read, write) = match named {
            Named::Pipe { read, write } => (
                format!("/proc/self/fd/{read}"),
                format!("/proc/self/fd/{write}"),
            ),
            Named::Fifo(path) => {
                let path = path.display().to_string();
                (path.clone(), path)
            }
        };
        // What an end's path answered, said with the end and the path: one
        // for its kind and its opening alike.
        let refused = |end: &'static str, path: &str| {
            let path = path.to_owned();
            move |source| Error::Opened { end, path, source }
        };
        // Each end's kind before either is opened: a number that is another
        // file's -- a device's, a terminal's -- is never opened at all.
        for (end, path) in [("reading", &read), ("writing", &write)] {
            let piped = std::fs::metadata(path)
                .map_err(refused(end, path))?
                .file_type()
                .is_fifo();
            if !piped {
                return Err(Error::Unpiped {
                    end,
                    path: path.clone(),
                });
            }
        }
        let open = |end, path: &String, how| {
            CString::new(path.as_str())
                .map_err(std::io::Error::other)
                .and_then(|named| {
                    openat2(At::WorkingDirectory, &named, how).map_err(std::io::Error::from)
                })
                .map(File::from)
                .map_err(refused(end, path))
        };
        Ok(Self {
            read: open("reading", &read, OpenHow::READ_WITHOUT_WAITING)?,
            write: open("writing", &write, OpenHow::WRITE_WITHOUT_WAITING)?,
            held: Vec::new(),
        })
    }

    /// How many tokens it holds.
    #[must_use]
    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// Tokens read, without waiting, until it holds `wanted` or none is
    /// left in the pipe: how many it holds then.
    ///
    /// # Errors
    ///
    /// [`Error::Taken`]: the pipe could not be read.
    pub fn taken(&mut self, wanted: usize) -> Result<usize, Error> {
        let mut byte = [0_u8; 1];
        while self.held.len() < wanted {
            // `read_exact` reads again where a signal broke the read off;
            // an empty pipe answers at once that it would wait.
            match self.read.read_exact(&mut byte) {
                Ok(()) => self.held.push(byte[0]),
                Err(error) if Errno::from_io_error(&error) == Some(Errno::AGAIN) => break,
                Err(error) => return Err(Error::Taken(error)),
            }
        }
        Ok(self.held.len())
    }

    /// Every token beyond `kept` given back, the last taken first, each as
    /// the byte it was read as.
    ///
    /// # Errors
    ///
    /// [`Error::Given`]: the pipe could not be written; the tokens not
    /// written are still held.
    pub fn given(&mut self, kept: usize) -> Result<(), Error> {
        while self.held.len() > kept {
            let last = self.held.len() - 1;
            self.write
                .write_all(&self.held[last..])
                .map_err(Error::Given)?;
            self.held.truncate(last);
        }
        Ok(())
    }
}

impl Drop for Pool {
    /// Every token given back: a runner that ends, by any way, leaves the
    /// run's pool as whole as it found it.
    fn drop(&mut self) {
        let _ = self.given(0);
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd as _;

    use proptest::prelude::*;

    use super::{Named, Pool, named, tokened, tokens_for, within};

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

    /// Verifies: REQ-CI-665. Technique: boundary values of the cores
    /// needed. Oracle: specification -- one token is the runner's own, the
    /// rest are the needs rounded up.
    #[test]
    fn programs_hold_their_cores_rounded_up_beside_the_runner_s_own() {
        for (needs, tokens) in [
            (0.0, 0),
            (0.01, 0),
            (1.0, 0),
            (1.01, 1),
            (2.0, 1),
            (16.5, 16),
            (-3.0, 0),
            (f64::NAN, super::MOST),
            (f64::INFINITY, super::MOST),
        ] {
            assert_eq!(tokens_for(needs), tokens, "{needs}");
        }
    }

    /// Verifies: REQ-CI-665. Technique: decision table over the tokens
    /// held and whether a program runs. Oracle: specification -- each in
    /// turn the tokens cover starts, and one always runs.
    #[test]
    fn programs_start_as_far_as_the_tokens_cover_them() {
        // Two small ones on the runner's own token, then one of four.
        assert_eq!(within(&[0.4, 0.5, 4.0], 0.0, 0, false), [0, 1]);
        assert_eq!(within(&[0.4, 0.5, 4.0], 0.0, 4, false), [0, 1, 2]);
        // One that does not fit is passed over for one that does.
        assert_eq!(within(&[4.0, 0.5], 2.0, 2, false), [1]);
        // Nothing runs: the first starts whatever the tokens.
        assert_eq!(within(&[64.0, 0.5], 0.0, 0, true), [0]);
        assert_eq!(within(&[], 0.0, 9, true), Vec::<usize>::new());
    }

    /// The jobserver of `count` tokens a pipe holds, as the driver makes
    /// it: each byte a token.
    fn jobserver(count: usize) -> (std::io::PipeReader, std::io::PipeWriter, Named) {
        use std::io::Write as _;
        let (read, mut write) = std::io::pipe().expect("a pipe");
        write.write_all(&vec![b'|'; count]).expect("filled");
        let named = Named::Pipe {
            read: read.as_raw_fd(),
            write: write.as_raw_fd(),
        };
        (read, write, named)
    }

    /// Verifies: REQ-CI-665. Technique: state transition of the tokens a
    /// pool holds -- taken up to what is wanted and what has come, given
    /// back beyond what is kept, all given back as it is dropped. Oracle:
    /// GNU make's protocol -- a token is a byte read, given back as the
    /// same byte; the pipe's own count of bytes.
    #[test]
    fn tokens_are_taken_as_they_have_come_and_given_back_as_read() {
        use std::io::Read as _;
        let (mut reading, writing, named) = jobserver(3);
        let mut pool = Pool::opened(&named).expect("opened");
        assert_eq!(pool.taken(2).expect("taken"), 2);
        assert_eq!(pool.taken(5).expect("taken"), 3, "as many as have come");
        assert_eq!(
            pool.taken(1).expect("taken"),
            3,
            "none given back by a take"
        );
        pool.given(1).expect("given");
        assert_eq!(pool.held(), 1);
        drop(pool);
        drop(writing);
        let mut back = Vec::new();
        reading.read_to_end(&mut back).expect("read");
        assert_eq!(back, b"|||", "each given back as the byte it was");
    }

    /// Verifies: REQ-CI-665. Technique: error guessing -- ends that are not
    /// the process's. Oracle: proc(5) -- a number of no open file opens
    /// nothing, and the pool says which end.
    #[test]
    fn a_jobserver_that_is_not_there_is_said_by_its_end() {
        let refused = Pool::opened(&Named::Pipe {
            read: i32::MAX,
            write: i32::MAX,
        })
        .expect_err("no such end");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("reading end, /proc/self/fd/2147483647"),
            "{said}"
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let gone = directory.path().join("gone");
        let refused = Pool::opened(&Named::Fifo(gone)).expect_err("no such pipe");
        let said = atomos_error::said(&refused);
        assert!(said.contains("reading end"), "{said}");
        // A number that is another file's: its bytes are no tokens, and
        // nothing is read from it or written to it.
        let other = directory.path().join("other");
        std::fs::write(&other, "kept").expect("written");
        let opened = std::fs::File::options()
            .read(true)
            .write(true)
            .open(&other)
            .expect("opened");
        let refused = Pool::opened(&Named::Pipe {
            read: opened.as_raw_fd(),
            write: opened.as_raw_fd(),
        })
        .expect_err("no pipe");
        let said = atomos_error::said(&refused);
        assert!(said.contains("is no pipe"), "{said}");
        assert_eq!(std::fs::read_to_string(&other).expect("read"), "kept");
    }

    /// Verifies: REQ-CI-665. Technique: fault injection -- a reading end
    /// the kernel refuses a read of, a writing end it refuses a write to.
    /// Oracle: read(2) and write(2) -- `EISDIR` for a directory, `EBADF`
    /// for a file not open for writing; each said as the pool's error, and
    /// a token not written still held.
    #[test]
    fn a_pipe_the_kernel_refuses_is_said_and_no_token_is_lost() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = directory.path().join("file");
        std::fs::write(&file, "").expect("written");
        let mut pool = Pool {
            read: std::fs::File::open(directory.path()).expect("the directory"),
            write: std::fs::File::open(&file).expect("read only"),
            held: vec![b'+'],
        };
        let refused = pool.taken(2).expect_err("a directory is read no token");
        assert!(matches!(refused, super::Error::Taken(_)), "{refused:?}");
        let refused = pool.given(0).expect_err("no token is written");
        assert!(matches!(refused, super::Error::Given(_)), "{refused:?}");
        assert_eq!(pool.held(), 1, "the token not written is held");
        assert_eq!(std::fs::read_to_string(&file).expect("read"), "");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-665. Technique: property over arbitrary needs
        /// and tokens. Oracle: the invariant -- the programs started never
        /// need more tokens than are held, unless none ran and one starts.
        #[test]
        fn the_programs_started_never_outrun_the_tokens(
            chosen in proptest::collection::vec(atomos_testkit::floats::within(0.0_f64..64.0), 0..20),
            running in atomos_testkit::floats::within(0.0_f64..64.0),
            tokens in 0usize..64,
            idle in any::<bool>(),
        ) {
            let started = within(&chosen, running, tokens, idle);
            let needs: f64 = running + started.iter().map(|index| chosen[*index]).sum::<f64>();
            let first_alone = idle && started.len() == 1;
            prop_assert!(first_alone || tokens_for(needs) <= tokens || started.is_empty());
            prop_assert!(started.windows(2).all(|pair| pair[0] < pair[1]));
            if idle && !chosen.is_empty() {
                prop_assert_eq!(started.first(), Some(&0));
            }
        }
    }

    /// Verifies: REQ-CI-665. Technique: state transition of the runner's
    /// tokens over its looks -- one never measured started first, two
    /// programs of a core each admitted, one of them ended, one never
    /// measured running alone, a third admitted beside one that needs three
    /// cores; boundary of a sum whose order changes its rounding. Oracle:
    /// specification -- tokens asked for only where the room admits a
    /// program, none for the first an idle runner starts, kept for the
    /// running and the admitted, the rest given back as the bytes they were
    /// read as.
    #[test]
    fn the_runner_s_tokens_follow_what_runs_and_what_the_room_admits() {
        use std::io::{Read as _, Write as _};
        let (mut reading, mut writing) = std::io::pipe().expect("a pipe");
        writing.write_all(b"ab").expect("two tokens");
        let mut pool = Pool::opened(&Named::Pipe {
            read: reading.as_raw_fd(),
            write: writing.as_raw_fd(),
        })
        .expect("opened");
        // One never measured, first of all: it starts on the runner's own
        // token and draws none of the free ones to itself.
        assert_eq!(tokened(&mut pool, &[0], &[64.0], &[]).expect("looked"), [0]);
        assert_eq!(pool.held(), 0);
        // Two of a core each, the runner idle: the first starts on its own
        // token, the second waits for one beside it.
        assert_eq!(
            tokened(&mut pool, &[0, 1], &[1.0, 1.0], &[]).expect("looked"),
            [0]
        );
        assert_eq!(pool.held(), 0);
        assert_eq!(
            tokened(&mut pool, &[1], &[1.0, 1.0], &[1.0]).expect("looked"),
            [1]
        );
        assert_eq!(pool.held(), 1);
        // One ended, nothing waits: its token goes back.
        assert_eq!(
            tokened(&mut pool, &[], &[], &[1.0]).expect("looked"),
            Vec::<usize>::new()
        );
        assert_eq!(pool.held(), 0);
        // One never measured runs alone, on the runner's own token: nothing
        // is asked for it while the room admits nothing.
        assert_eq!(
            tokened(&mut pool, &[], &[], &[64.0]).expect("looked"),
            Vec::<usize>::new()
        );
        assert_eq!(pool.held(), 0);
        // A third admitted beside one of three cores: three tokens wanted,
        // the two that have come kept for it while it waits.
        assert_eq!(
            tokened(&mut pool, &[0], &[1.0], &[3.0]).expect("looked"),
            Vec::<usize>::new()
        );
        assert_eq!(pool.held(), 2);
        // Needs whose sum, added one by one, comes to a little more than
        // three cores, and to three added otherwise: the tokens asked for
        // are the ones the start counts -- a third token, there to be
        // taken -- and all three start.
        writing.write_all(b"c").expect("a third token");
        assert_eq!(
            tokened(&mut pool, &[0, 1, 2], &[1.15, 0.2, 0.1], &[0.8, 0.75]).expect("looked"),
            [0, 1, 2]
        );
        assert_eq!(pool.held(), 3);
        drop(pool);
        drop(writing);
        let mut back = Vec::new();
        reading.read_to_end(&mut back).expect("read");
        back.sort_unstable();
        assert_eq!(back, b"abc", "every token given back as it was read");
    }
}
