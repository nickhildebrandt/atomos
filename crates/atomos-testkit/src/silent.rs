// SPDX-License-Identifier: Apache-2.0

//! Connections that say nothing, opened at a steady rate from many
//! addresses of the loopback and held until the server ends them -- a
//! neighbour holding a server's connections that have not logged in, the
//! ones `sshd`'s `MaxStartups` counts -- and beside them a client's
//! connections at times of the test's choosing, each given up once the
//! server said its first words or ended it: whether the server still
//! answers anybody while the neighbour holds it ([`held`]).
//!
//! **One address, one connection.** A server that penalises an address --
//! `sshd`'s `PerSourcePenalties`, a `/32` each -- sees each address of the
//! neighbour's hold one connection at a time: a connection is opened from
//! the address that has been free the longest, and an address is free
//! again once the server ended its connection. A connection whose time
//! comes while every address holds one is not opened, and counted. Every
//! address of `127.0.0.0/8` is the loopback's own -- the kernel's local
//! route for it -- so a network of the test's own needs none added
//! ([`crate::network_namespace::isolated`], where a flood of connections
//! belongs).
//!
//! **No pause.** One thread waits, by `poll(2)`, for whichever comes
//! first: a connection's words or its end, or the next connection's time
//! on the schedule -- the load's own clock. A connection whose time has
//! come is opened however late the thread is, so that the schedule's every
//! connection before the end is opened or counted.
//!
//! What it answers is every connection as it went -- whose, from where,
//! when it was opened, what the server said first, and when the server
//! ended it -- and the caller judges by the server's words which were let
//! in ([`Held::held_at`]).

use std::collections::VecDeque;
use std::io::{ErrorKind, Read};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::{AddressFamily, SocketType};
use atomos_syscall::time::Timespec;

/// How many of the server's first bytes a connection keeps: a banner's, or
/// a refusal's line.
pub const FIRST_WORDS: usize = 256;

/// The load: a neighbour's connections and a client's beside them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbour {
    /// The server, on the loopback.
    pub server: SocketAddrV4,
    /// The neighbour's addresses, each holding one connection at a time.
    pub addresses: Vec<Ipv4Addr>,
    /// How many connections the neighbour opens a second.
    pub per_second: NonZeroU32,
    /// The client's address, none of the neighbour's.
    pub client: Ipv4Addr,
    /// When, after the start, the client connects.
    pub asked_at: Vec<Duration>,
    /// How long after the start the neighbour opens its last connection,
    /// and every connection is given up.
    pub lasting: Duration,
}

/// Whose a connection is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Of {
    /// The neighbour's, held until the server ends it.
    Neighbour,
    /// The client's, given up once the server said something or ended it.
    Client,
}

/// One connection, as it went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    /// Whose it is.
    pub of: Of,
    /// Its address.
    pub from: Ipv4Addr,
    /// When it was opened, after the start.
    pub opened: Duration,
    /// What the server said first, at most [`FIRST_WORDS`] bytes of it.
    pub said: Vec<u8>,
    /// When the server ended it, after the start: none where it was given
    /// up first, at the end or by the client once answered.
    pub ended: Option<Duration>,
}

/// Every connection of a load, in the order each was opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The connections.
    pub connections: Vec<Connection>,
    /// The neighbour's connections whose time came while every one of its
    /// addresses held one.
    pub unopened: usize,
}

impl Held {
    /// How many of the neighbour's connections the server held at `at`:
    /// opened by then, let in -- its first words, said by then, those
    /// `let_in` takes for a server's that took it -- and not ended by then.
    #[must_use]
    pub fn held_at(&self, at: Duration, let_in: impl Fn(&[u8]) -> bool) -> usize {
        self.connections
            .iter()
            .filter(|connection| {
                connection.of == Of::Neighbour
                    && connection.opened <= at
                    && let_in(&connection.said)
                    && connection.ended.is_none_or(|ended| ended > at)
            })
            .count()
    }

    /// The client's connections, in the order each was opened.
    pub fn client(&self) -> impl Iterator<Item = &Connection> {
        self.connections
            .iter()
            .filter(|connection| connection.of == Of::Client)
    }
}

/// A connection open, and its record so far.
struct Open {
    stream: TcpStream,
    record: Connection,
}

/// The neighbour's addresses, the one free the longest first.
struct Addresses {
    free: VecDeque<Ipv4Addr>,
}

impl Addresses {
    /// The address free the longest, taken.
    fn taken(&mut self) -> Option<Ipv4Addr> {
        self.free.pop_front()
    }

    /// `address` free again, the last in the line.
    fn given_back(&mut self, address: Ipv4Addr) {
        self.free.push_back(address);
    }
}

/// When the `count`th connection of `per_second` a second is due, counted
/// from nought.
fn due(count: u32, per_second: NonZeroU32) -> Duration {
    Duration::from_secs(u64::from(count)) / per_second.get()
}

/// A connection from `from` to `server`, opened and then read without
/// waiting.
fn connected(from: Ipv4Addr, server: SocketAddrV4) -> Result<TcpStream, std::io::Error> {
    let socket = atomos_syscall::net::socket(AddressFamily::INET, SocketType::STREAM, None)?;
    atomos_syscall::net::bind(&socket, &SocketAddrV4::new(from, 0))?;
    atomos_syscall::net::connect(&socket, &server)?;
    let stream = TcpStream::from(socket);
    stream.set_nonblocking(true)?;
    Ok(stream)
}

/// What a readable connection, `stream`, gave until it had nothing more
/// to give at once: words, kept to [`FIRST_WORDS`], and whether it ended --
/// the server's close, or a reset.
fn read(mut stream: impl Read, said: &mut Vec<u8>) -> Result<bool, std::io::Error> {
    let mut chunk = [0_u8; FIRST_WORDS];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return Ok(true),
            Ok(count) => {
                let room = FIRST_WORDS.saturating_sub(said.len());
                said.extend(chunk.iter().take(count.min(room)));
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(false),
            Err(error) if error.kind() == ErrorKind::ConnectionReset => return Ok(true),
            Err(error) => return Err(error),
        }
    }
}

/// The load `neighbour` held against its server: every connection as it
/// went.
///
/// # Errors
///
/// Where a socket cannot be made, bound, connected or read, or the wait
/// fails: a server that is not there refuses the first connection.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until 05-pollmovers takes it onto the event loop, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
pub fn held(neighbour: &Neighbour) -> Result<Held, std::io::Error> {
    let start = Instant::now();
    let mut addresses = Addresses {
        free: neighbour.addresses.iter().copied().collect(),
    };
    let mut asked: VecDeque<Duration> = neighbour.asked_at.iter().copied().collect();
    asked.make_contiguous().sort();
    let mut next = 0_u32;
    let mut open: Vec<Open> = Vec::new();
    let mut done: Vec<Connection> = Vec::new();
    let mut unopened = 0;
    loop {
        let now = start.elapsed();
        // Every connection whose time has come, the neighbour's and the
        // client's, opened -- or counted, where no address is free.
        while due(next, neighbour.per_second) < neighbour.lasting
            && due(next, neighbour.per_second) <= now
        {
            next += 1;
            let Some(from) = addresses.taken() else {
                unopened += 1;
                continue;
            };
            open.push(opened(Of::Neighbour, from, neighbour.server, start)?);
        }
        while asked
            .front()
            .is_some_and(|at| *at < neighbour.lasting && *at <= now)
        {
            asked.pop_front();
            open.push(opened(
                Of::Client,
                neighbour.client,
                neighbour.server,
                start,
            )?);
        }
        let now = start.elapsed();
        if now >= neighbour.lasting {
            done.extend(open.into_iter().map(|connection| connection.record));
            done.sort_by_key(|connection| connection.opened);
            return Ok(Held {
                connections: done,
                unopened,
            });
        }
        // What comes next: the neighbour's next connection, the client's,
        // or the end, whichever is the soonest.
        let soonest = [due(next, neighbour.per_second)]
            .into_iter()
            .chain(asked.front().copied())
            .fold(neighbour.lasting, Duration::min);
        let left = soonest.saturating_sub(now);
        let bound = Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(left.subsec_nanos()),
        };
        let ready: Vec<bool> = {
            let mut watched: Vec<PollFd<'_>> = open
                .iter()
                .map(|connection| {
                    PollFd::new(&connection.stream, PollFlags::IN | PollFlags::READ_HANG_UP)
                })
                .collect();
            atomos_syscall::event::poll(&mut watched, Some(&bound))?;
            watched
                .iter()
                .map(|watched| !watched.revents().is_empty())
                .collect()
        };
        let mut kept = Vec::with_capacity(open.len());
        for (mut connection, readable) in open.into_iter().zip(ready) {
            let ended = readable && read(&connection.stream, &mut connection.record.said)?;
            if ended {
                connection.record.ended = Some(start.elapsed());
            }
            // The neighbour holds its connection until the server ends it;
            // the client gives its own up once answered.
            let keep = match connection.record.of {
                Of::Neighbour => !ended,
                Of::Client => !ended && connection.record.said.is_empty(),
            };
            if ended && connection.record.of == Of::Neighbour {
                addresses.given_back(connection.record.from);
            }
            if keep {
                kept.push(connection);
            } else {
                done.push(connection.record);
            }
        }
        open = kept;
    }
}

/// A connection of `of`'s from `from` to `server`, opened at once.
fn opened(
    of: Of,
    from: Ipv4Addr,
    server: SocketAddrV4,
    start: Instant,
) -> Result<Open, std::io::Error> {
    Ok(Open {
        stream: connected(from, server)?,
        record: Connection {
            of,
            from,
            opened: start.elapsed(),
            said: Vec::new(),
            ended: None,
        },
    })
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read};
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
    use std::num::NonZeroU32;
    use std::time::Duration;

    use super::{Addresses, Connection, FIRST_WORDS, Held, Neighbour, Of, due, held, read};
    use crate::timeout::Timeout;

    /// The schedule: the `n`th connection of `r` a second at `n / r`
    /// seconds, the first at once.
    #[test]
    fn the_nth_connection_is_due_at_n_over_the_rate() {
        let (one, four) = (
            NonZeroU32::new(1).expect("one"),
            NonZeroU32::new(4).expect("four"),
        );
        assert_eq!(due(0, four), Duration::ZERO);
        assert_eq!(due(1, one).as_secs(), 1);
        assert_eq!(due(3, four) * 4, due(3, one));
        assert_eq!(due(8, four), due(2, one));
    }

    /// The address free the longest is taken first, and one given back
    /// waits behind every other.
    #[test]
    fn the_address_free_the_longest_is_taken_first() {
        let [one, two] = [Ipv4Addr::new(127, 1, 0, 1), Ipv4Addr::new(127, 1, 0, 2)];
        let mut addresses = Addresses {
            free: [one, two].into(),
        };
        assert_eq!(addresses.taken(), Some(one));
        addresses.given_back(one);
        assert_eq!(addresses.taken(), Some(two));
        assert_eq!(addresses.taken(), Some(one));
        assert_eq!(addresses.taken(), None);
    }

    /// What the server held at a time: the neighbour's connections opened
    /// by then, let in and not yet ended -- never the client's.
    #[test]
    fn held_counts_the_neighbour_s_connections_let_in_and_not_ended() {
        let at = |seconds| Duration::from_secs(seconds);
        let connection = |of, said: &[u8], opened, ended: Option<u64>| Connection {
            of,
            from: Ipv4Addr::new(127, 1, 0, 1),
            opened: at(opened),
            said: said.to_vec(),
            ended: ended.map(at),
        };
        let held = Held {
            connections: vec![
                connection(Of::Neighbour, b"in", 0, Some(5)),
                connection(Of::Neighbour, b"in", 2, None),
                connection(Of::Neighbour, b"out", 1, Some(1)),
                connection(Of::Client, b"in", 1, None),
            ],
            unopened: 0,
        };
        let let_in = |said: &[u8]| said == b"in";
        assert_eq!(held.held_at(at(1), let_in), 1);
        assert_eq!(held.held_at(at(3), let_in), 2);
        assert_eq!(held.held_at(at(5), let_in), 1);
        assert_eq!(held.client().count(), 1);
    }

    /// The connections due within `lasting` at `rate` a second.
    fn due_within(lasting: Duration, rate: NonZeroU32) -> usize {
        (0..=u32::MAX)
            .take_while(|count| due(*count, rate) < lasting)
            .count()
    }

    /// The neighbour's connections of `held`.
    fn the_neighbour_s(held: &Held) -> Vec<&Connection> {
        held.connections
            .iter()
            .filter(|connection| connection.of == Of::Neighbour)
            .collect()
    }

    /// A load against a server that greets each connection and then says
    /// nothing -- the test kit's prefaced relay, in front of a listening
    /// socket of the test's own that takes no connection from its queue --
    /// on the loopback: the neighbour's one address holds its first
    /// connection, greeted and never ended, while every connection due
    /// after it is counted unopened; the client's connection, from an
    /// address of its own, is greeted and given up.
    #[test]
    fn a_neighbour_holds_one_connection_an_address_and_the_client_is_answered() {
        let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port of the test's own");
        let upstream = silent.local_addr().expect("its address").port();
        let greeting = crate::prefaced::Prefaced::start(upstream, b"hello\r\n".to_vec());
        // A tenth of an answer's patience; the client asked at a third of it.
        let lasting = Timeout::Answer.duration() / 10;
        let rate = NonZeroU32::new(4).expect("four");
        let client = Ipv4Addr::new(127, 2, 0, 1);
        let load = Neighbour {
            server: SocketAddrV4::new(Ipv4Addr::LOCALHOST, greeting.port()),
            addresses: vec![Ipv4Addr::new(127, 1, 0, 1)],
            per_second: rate,
            client,
            asked_at: vec![lasting / 3, lasting * 2],
            lasting,
        };
        let held = held(&load).expect("held");
        drop(greeting);
        let neighbour = the_neighbour_s(&held);
        assert_eq!(neighbour.len(), 1, "{held:?}");
        assert_eq!(
            (
                neighbour[0].from,
                neighbour[0].said.as_slice(),
                neighbour[0].ended
            ),
            (Ipv4Addr::new(127, 1, 0, 1), &b"hello\r\n"[..], None)
        );
        assert_eq!(held.unopened, due_within(lasting, rate) - 1, "{held:?}");
        assert_eq!(held.held_at(lasting, |said| said == b"hello\r\n"), 1);
        let answered: Vec<&Connection> = held.client().collect();
        assert_eq!(answered.len(), 1, "{held:?}");
        assert_eq!(
            (answered[0].from, answered[0].said.as_slice()),
            (client, &b"hello\r\n"[..])
        );
    }

    /// A load against a server that ends every connection at once,
    /// saying nothing -- the prefaced relay in front of a port that
    /// refuses, which closes each client it cannot relay -- on the
    /// loopback: each of the neighbour's connections ended and its address
    /// free again for the next, every connection due opened or counted;
    /// and the client's ended with no word.
    #[test]
    fn a_connection_the_server_ends_frees_its_address() {
        let (_held, refusing) = crate::listening::refusing();
        let ending = crate::prefaced::Prefaced::start(refusing.port(), Vec::new());
        let lasting = Timeout::Answer.duration() / 10;
        let rate = NonZeroU32::new(4).expect("four");
        let load = Neighbour {
            server: SocketAddrV4::new(Ipv4Addr::LOCALHOST, ending.port()),
            addresses: vec![Ipv4Addr::new(127, 1, 0, 1)],
            per_second: rate,
            client: Ipv4Addr::new(127, 2, 0, 1),
            asked_at: vec![lasting / 3],
            lasting,
        };
        let held = held(&load).expect("held");
        drop(ending);
        let neighbour = the_neighbour_s(&held);
        assert!(neighbour.len() > 1, "{held:?}");
        assert_eq!(neighbour.len() + held.unopened, due_within(lasting, rate));
        assert!(
            neighbour.iter().all(|connection| connection.said.is_empty()
                && connection.from == Ipv4Addr::new(127, 1, 0, 1)),
            "{held:?}"
        );
        // Each ended before the next was opened: one address, one at a time.
        for pair in neighbour.windows(2) {
            assert!(
                pair[0].ended.is_some_and(|ended| ended <= pair[1].opened),
                "{held:?}"
            );
        }
        let answered: Vec<&Connection> = held.client().collect();
        assert_eq!(answered.len(), 1, "{held:?}");
        assert!(answered[0].said.is_empty() && answered[0].ended.is_some());
    }

    /// What a connection gave until it had nothing more at once: its words,
    /// kept to [`FIRST_WORDS`], and its end where the server closed or
    /// reset it; any other failure of the read is said.
    #[test]
    fn a_read_keeps_the_first_words_and_ends_at_a_close_or_a_reset() {
        /// Says `words` a chunk at a time, then answers `then`.
        struct Saying {
            words: Vec<u8>,
            then: Option<ErrorKind>,
        }
        impl Read for Saying {
            fn read(&mut self, chunk: &mut [u8]) -> std::io::Result<usize> {
                if self.words.is_empty() {
                    return self.then.map_or(Ok(0), |kind| Err(kind.into()));
                }
                let count = chunk.len().min(self.words.len());
                chunk[..count].copy_from_slice(&self.words[..count]);
                self.words.drain(..count);
                Ok(count)
            }
        }
        let long = vec![b'x'; FIRST_WORDS * 2];
        for (then, ended) in [
            (None, Some(true)),
            (Some(ErrorKind::ConnectionReset), Some(true)),
            (Some(ErrorKind::WouldBlock), Some(false)),
            (Some(ErrorKind::PermissionDenied), None),
        ] {
            let mut said = Vec::new();
            let read = read(
                Saying {
                    words: long.clone(),
                    then,
                },
                &mut said,
            );
            assert_eq!(read.ok(), ended, "{then:?}");
            assert_eq!(said, long[..FIRST_WORDS], "{then:?}");
        }
    }

    /// A server that is not there refuses the first connection, which is
    /// said.
    #[test]
    fn a_server_that_is_not_there_is_said() {
        let (_held, refusing) = crate::listening::refusing();
        let load = Neighbour {
            server: refusing,
            addresses: vec![Ipv4Addr::new(127, 1, 0, 1)],
            per_second: NonZeroU32::new(1).expect("one"),
            client: Ipv4Addr::new(127, 2, 0, 1),
            asked_at: Vec::new(),
            lasting: Timeout::Answer.duration() / 30,
        };
        assert!(held(&load).is_err());
    }
}
