// SPDX-License-Identifier: Apache-2.0

//! The provider served on the person's session bus (decision 0205, roadmap
//! M22.48), through atomos's own D-Bus client (`atomos-dbus`, decision
//! 0150): the name [`NAME`] taken, every call to [`PATH`] answered.
//!
//! The thread that serves reads the bus and answers what needs no index
//! at once -- `Introspect`, `Ping` (at every path, the connection's own),
//! a result opened or the search launched by Files
//! (`atomos_search_interface::provider`), a refusal -- and hands what does to
//! the thread that searches ([`crate::queries`]), each query with its
//! place among its sender's, so that the bus is read while one is
//! searched and a query typed over is given up; at most [`SEARCHES`] at
//! once, past which a query is refused. The searcher's answers
//! come back by a channel and an `eventfd(2)` this thread waits on beside
//! the bus, with `poll(2)` and nothing else. A call that asks for no
//! answer (`NO_REPLY_EXPECTED`) is given none.
//!
//! A call to catch up ([`CATCH_UP`]) is handed to the follower
//! ([`CatchingUp`]) and answered once it is met, at most [`CATCHING_UP`]
//! of them waiting at once; the follower's word comes by a descriptor this
//! thread waits on beside the bus too. A question of Files' search
//! ([`FIND`]) is handed to the searcher as a query is, numbered among its
//! sender's and bounded with them.

use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::{self, Flags, Kind, Message};
use atomos_dbus::specified::{
    INVALID_ARGS, LIMITS_EXCEEDED, UNKNOWN_INTERFACE, UNKNOWN_METHOD, UNKNOWN_OBJECT,
};
use atomos_search_interface::provider::{self as interface, Call};
use atomos_search_interface::{
    CATCH_UP, FIND, INDEX, INTERFACE, INTROSPECTABLE, INTROSPECTION, NAME, OPEN_FILE, PATH, PEER,
    SEARCH, Unmade, find,
};
use atomos_syscall::event::{EventfdFlags, PollFd, PollFlags};
use atomos_syscall_process::Errno;

use crate::follower::CatchingUp;
use crate::index::Index;
use crate::provider;
use crate::queries::{self, Asked, Generations, Job, Ticket};

/// The longest a message waits to be written to the bus's socket.
pub const SENDING: Duration = Duration::from_secs(1);

/// The longest taking the name waits for the bus.
pub const NAMING: Duration = Duration::from_secs(5);

/// The most searches handed to the searcher and not yet answered: a
/// bound on what callers make the service hold, past which a query is
/// refused (`LimitsExceeded`) -- the shell has one at a time, and the
/// stale ones among them are answered without a search.
pub const SEARCHES: usize = 64;

/// The most calls to catch up that wait for the follower at once: a bound
/// on what callers make the service hold, past which a call is refused
/// (`LimitsExceeded`).
pub const CATCHING_UP: usize = 64;

/// `RequestName`'s `DO_NOT_QUEUE`: the name now, or not at all.
const DO_NOT_QUEUE: u32 = 4;

/// `RequestName`'s answer for the name taken.
const PRIMARY_OWNER: u32 = 1;

atomos_error::error! {
    /// Why the provider could not be served, or stopped.
    #[derive(Debug)]
    pub enum Error {
        /// The bus failed.
        #[error("the session bus failed")]
        Bus(#[from] connection::Error),
        /// An answer could not be made.
        #[error("an answer could not be made")]
        Unmade(#[from] Unmade),
        /// A message could not be made: the call was none an answer can be
        /// made to.
        #[error("a message could not be made")]
        Message(#[from] message::Error),
        /// Another connection holds the name.
        #[error("{NAME} is held by another connection (RequestName answered {answer})")]
        Taken {
            /// What `RequestName` answered.
            answer: u32,
        },
        /// The kernel refused to wait or to wake.
        #[error("the kernel refused to wait for the bus or the searcher")]
        Kernel(#[source] Errno),
        /// The searcher ended before it was asked to.
        #[error("the thread that searches ended")]
        Searcher,
    }
}

/// The name [`NAME`] taken on `connection`.
///
/// # Errors
///
/// [`Error::Bus`] where the bus failed, [`Error::Taken`] where another
/// connection holds the name.
pub fn named(connection: &mut Connection) -> Result<(), Error> {
    match connection.request_name(NAME, DO_NOT_QUEUE, NAMING)? {
        PRIMARY_OWNER => Ok(()),
        answer => Err(Error::Taken { answer }),
    }
}

/// The provider served on `connection` from `index` of the home at
/// `home`, each call to catch up asked of the follower by `catching_up`,
/// until one of `stops` is readable.
///
/// # Errors
///
/// [`Error`] where the bus failed or the searcher ended.
pub fn serve(
    connection: &mut Connection,
    index: &Arc<RwLock<Index>>,
    home: &Path,
    catching_up: &CatchingUp,
    stops: &[BorrowedFd<'_>],
) -> Result<(), Error> {
    let wake = File::from(
        atomos_syscall::event::eventfd(0, EventfdFlags::NONBLOCK).map_err(Error::Kernel)?,
    );
    let (jobs, waiting) = mpsc::channel::<Job>();
    let (answering, answers) = mpsc::channel::<Result<Message, Unmade>>();
    let home_path = home.to_path_buf();
    std::thread::scope(|scope| {
        let searcher = {
            let (index, home, wake) = (Arc::clone(index), home_path.clone(), &wake);
            scope.spawn(move || {
                // A wake that cannot be written leaves an answer waiting
                // until the next turn of the bus.
                let woken = || drop((&*wake).write_all(&1_u64.to_ne_bytes()));
                queries::serve(&waiting, &answering, &woken, &index, &home);
            })
        };
        let mut served = Served {
            connection,
            home: home_path,
            generations: Generations::default(),
            jobs,
            searching: 0,
            catching_up,
            waiting: Vec::new(),
        };
        let result = served.turns(&wake, &answers, stops);
        // The searcher ends once no job can come.
        drop(served);
        let _ = searcher.join();
        result
    })
}

/// The serving thread's state.
struct Served<'a> {
    connection: &'a mut Connection,
    home: PathBuf,
    generations: Generations,
    jobs: Sender<Job>,
    /// The searches handed to the searcher and not yet answered.
    searching: usize,
    /// The follower, asked to catch up.
    catching_up: &'a CatchingUp,
    /// The calls to catch up not yet answered, each with its ask's number.
    waiting: Vec<(Message, u64)>,
}

impl Served<'_> {
    /// Turns of the loop until one of `stops` is readable.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted until 04-servingusers4 takes it onto the event loop, by 2027-03-26 (ci/owners.tsv, decision 0149)"
    )]
    fn turns(
        &mut self,
        wake: &File,
        answers: &Receiver<Result<Message, Unmade>>,
        stops: &[BorrowedFd<'_>],
    ) -> Result<(), Error> {
        loop {
            while let Some(message) = self.connection.receive(Duration::ZERO)? {
                self.called(message)?;
            }
            let mut ready: Vec<PollFd<'_>> = vec![
                PollFd::new(&*self.connection, PollFlags::IN),
                PollFd::new(wake, PollFlags::IN),
                PollFd::new(self.catching_up, PollFlags::IN),
            ];
            ready.extend(stops.iter().map(|stop| PollFd::new(stop, PollFlags::IN)));
            atomos_syscall::event::poll(&mut ready, None).map_err(Error::Kernel)?;
            if ready[3..].iter().any(|stop| !stop.revents().is_empty()) {
                return Ok(());
            }
            let (answered, met) = (
                !ready[1].revents().is_empty(),
                !ready[2].revents().is_empty(),
            );
            drop(ready);
            if met {
                self.caught_up()?;
            }
            if answered {
                let mut counter = [0_u8; 8];
                // Nought already, where a wake was read before.
                let _ = atomos_syscall::io::read(wake.as_fd(), &mut counter);
                // A searcher gone is found by the next job handed to it.
                for answer in answers.try_iter() {
                    self.searching -= 1;
                    self.connection.send(&answer?, SENDING)?;
                }
            }
        }
    }

    /// `message` answered, where it is a call that asks for an answer.
    fn called(&mut self, message: Message) -> Result<(), Error> {
        if message.kind() != Kind::MethodCall {
            return Ok(());
        }
        let answer = self.answer(message)?;
        if let Some(answer) = answer {
            self.connection.send(&answer, SENDING)?;
        }
        Ok(())
    }

    /// The answer to the call `call` -- none where it waits for the
    /// searcher or asks for none.
    fn answer(&mut self, call: Message) -> Result<Option<Message>, Error> {
        let path = call.path().map_or_default(ToString::to_string);
        let interface = call.interface().map(ToString::to_string);
        let member = call.member().map_or_default(ToString::to_string);
        let quiet = call.flags().contains(Flags::NO_REPLY_EXPECTED);
        let answer = match (interface.as_deref(), member.as_str()) {
            // The connection's own, answered at every path.
            (Some(PEER) | None, "Ping") => Message::method_return(&call)?,
            _ if path != PATH => {
                Message::error(&call, UNKNOWN_OBJECT, &format!("no object is at {path}"))?
            }
            (Some(INTROSPECTABLE) | None, "Introspect") => {
                Message::method_return(&call)?.with_body(vec![INTROSPECTION.into()])?
            }
            (Some(standard @ (INTROSPECTABLE | PEER)), _) => Message::error(
                &call,
                UNKNOWN_METHOD,
                &format!("the interface {standard} has no method {member}"),
            )?,
            (Some(INDEX) | None, FIND) => {
                // A body that does not decode is of no method's signature.
                match find::read(call.body().unwrap_or(&[])) {
                    Ok(asked) => return self.searched(call, Asked::Find(asked), quiet),
                    Err(refused) => {
                        Message::error(&call, refused.error_name(), &refused.to_string())?
                    }
                }
            }
            (Some(INDEX), _) | (None, CATCH_UP) => {
                let given = call.signature().to_string();
                if member != CATCH_UP {
                    Message::error(
                        &call,
                        UNKNOWN_METHOD,
                        &format!("the interface {INDEX} has no method {member}"),
                    )?
                } else if !given.is_empty() {
                    Message::error(
                        &call,
                        INVALID_ARGS,
                        &format!("{CATCH_UP} takes no arguments, not ({given})"),
                    )?
                } else {
                    return self.catch_up(call, quiet);
                }
            }
            (Some(INTERFACE) | None, _) => {
                // A body that does not decode is of no method's signature.
                let read = interface::call(&member, call.body().unwrap_or(&[]));
                match read {
                    Ok(asked) => return self.asked(call, asked, quiet),
                    Err(refused) => {
                        Message::error(&call, refused.error_name(), &refused.to_string())?
                    }
                }
            }
            (Some(other), _) => Message::error(
                &call,
                UNKNOWN_INTERFACE,
                &format!("{PATH} has no interface {other}"),
            )?,
        };
        Ok((!quiet).then_some(answer))
    }

    /// The call `call` of the interface, read as `asked`: a query or a
    /// description handed to the searcher, a result opened or the search
    /// launched by Files.
    fn asked(&mut self, call: Message, asked: Call, quiet: bool) -> Result<Option<Message>, Error> {
        let asked = match asked {
            Call::Initial { terms } | Call::Subsearch { terms } => Asked::Results(terms),
            Call::Metas { identifiers } => Asked::Metas(identifiers),
            Call::Activate { identifier } => {
                if let Err(malformed) = provider::read(&self.home, &identifier) {
                    let refused = Message::error(&call, INVALID_ARGS, &malformed.to_string())?;
                    return Ok((!quiet).then_some(refused));
                }
                let opening = interface::asked_of_files(OPEN_FILE, identifier)?;
                self.connection.send(&opening, SENDING)?;
                return returned(&call, quiet);
            }
            Call::Launch { terms } => {
                let searching = interface::asked_of_files(SEARCH, terms.join(" "))?;
                self.connection.send(&searching, SENDING)?;
                return returned(&call, quiet);
            }
        };
        self.searched(call, asked, quiet)
    }

    /// The call `call`, which asks `asked` of the index, handed to the
    /// searcher -- a query, or a question of Files', numbered among its
    /// sender's -- and refused where [`SEARCHES`] wait already; none where
    /// it asks for no answer.
    fn searched(
        &mut self,
        call: Message,
        asked: Asked,
        quiet: bool,
    ) -> Result<Option<Message>, Error> {
        if quiet {
            return Ok(None);
        }
        if self.searching >= SEARCHES {
            let refused = Message::error(
                &call,
                LIMITS_EXCEEDED,
                &format!("{SEARCHES} searches wait for their answers already"),
            )?;
            return Ok(Some(refused));
        }
        let ticket = match asked {
            Asked::Results(_) | Asked::Find(_) => {
                let sender = call.sender().map_or_default(ToString::to_string);
                self.generations.ticket(&sender)
            }
            Asked::Metas(_) => Ticket::lasting(),
        };
        let job = Job {
            call,
            asked,
            ticket,
        };
        self.jobs.send(job).map_err(|_| Error::Searcher)?;
        self.searching += 1;
        Ok(None)
    }
}

impl Served<'_> {
    /// The call `call` to catch up handed to the follower, to be answered
    /// once it is met -- none where it asks for no answer, and refused
    /// where [`CATCHING_UP`] calls wait already.
    fn catch_up(&mut self, call: Message, quiet: bool) -> Result<Option<Message>, Error> {
        if quiet {
            return Ok(None);
        }
        if self.waiting.len() >= CATCHING_UP {
            let refused = Message::error(
                &call,
                LIMITS_EXCEEDED,
                &format!("{CATCHING_UP} calls wait for the index to catch up already"),
            )?;
            return Ok(Some(refused));
        }
        let ask = self.catching_up.ask();
        self.waiting.push((call, ask));
        Ok(None)
    }

    /// Every call to catch up whose ask the follower met, answered.
    fn caught_up(&mut self) -> Result<(), Error> {
        let met = self.catching_up.met();
        let (answered, waiting) = std::mem::take(&mut self.waiting)
            .into_iter()
            .partition(|(_, ask)| *ask <= met);
        self.waiting = waiting;
        for (call, _) in answered {
            self.connection
                .send(&Message::method_return(&call)?, SENDING)?;
        }
        Ok(())
    }
}

/// The empty answer to `call`, where it asks for one.
fn returned(call: &Message, quiet: bool) -> Result<Option<Message>, Error> {
    Ok(if quiet {
        None
    } else {
        Some(Message::method_return(call)?)
    })
}

/// An `eventfd(2)` that ends what waits on it once written: the stop of a
/// test, or of a follower.
///
/// # Errors
///
/// What the kernel answered.
pub fn stop() -> Result<OwnedFd, Errno> {
    atomos_syscall::event::eventfd(0, EventfdFlags::empty())
}

/// `stop` written, so that what waits on it ends.
///
/// # Errors
///
/// What the kernel answered.
pub fn stopped(stop: &OwnedFd) -> Result<(), std::io::Error> {
    (&File::from(stop.try_clone()?)).write_all(&1_u64.to_ne_bytes())
}
