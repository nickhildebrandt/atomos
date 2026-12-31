// SPDX-License-Identifier: Apache-2.0

//! The feed as the person's search service asks for it and reads it: the
//! home passed with `Grant`, the reply read -- the datasets granted, or the
//! typed refusal -- and the connection taken from Varlink to read the
//! frames each `?` is answered with.

use std::io::Write as _;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Instant;

use atomos_json::{Map, Value};
use atomos_syscall::event::PollFlags;
use atomos_syscall::io::retry_on_intr;
use atomos_varlink::client::Client;
use atomos_varlink::message::{Call, Reply};

use crate::refusal::Refusal;
use crate::{ASK, BATCH, Error, GRANT, LIMIT, PATIENCE, frame};

/// A feed granted: its frames, and the datasets beneath the home it
/// tells of too, each by its path beneath the home.
#[derive(Debug)]
pub struct Granted {
    /// The feed.
    pub feed: Feed,
    /// The datasets beneath the home that are marked with it.
    pub datasets: Vec<String>,
}

/// The feed of `home`, asked of the feed's service at the socket `path`.
///
/// # Errors
///
/// [`Error::Unreachable`] where no service listens there,
/// [`Error::Varlink`] where the exchange failed, [`Error::Refused`] with
/// the refusal the service answered, and [`Error::Answer`] for a reply
/// that is no grant.
pub fn requested(path: &Path, home: &OwnedFd) -> Result<Granted, Error> {
    let mut client =
        Client::connect(path, LIMIT, PATIENCE).map_err(|source| Error::Unreachable {
            path: path.to_path_buf(),
            source,
        })?;
    let passed = home.try_clone().map_err(Error::Framing)?;
    let mut call = Call::new(GRANT, Map::new());
    call.upgrade = true;
    let answer = client
        .call(&call, vec![passed], PATIENCE)
        .map_err(Error::Varlink)?;
    if answer.reply.error.is_some() {
        return Err(Error::Refused(Refusal::of(&answer.reply)));
    }
    let datasets = datasets(&answer.reply).ok_or(Error::Answer)?;
    let (stream, pending) = client.upgraded();
    Ok(Granted {
        feed: Feed { stream, pending },
        datasets,
    })
}

/// The datasets a grant's reply names; none where it names them otherwise
/// than as the interface declares.
#[must_use]
pub fn datasets(reply: &Reply) -> Option<Vec<String>> {
    match reply.parameters.get("datasets")? {
        Value::Array(names) => names
            .iter()
            .map(|name| name.as_str().map(str::to_owned))
            .collect(),
        _ => None,
    }
}

/// The feed's events as the person's service reads them: the connection to
/// the feed's service, and the bytes of a frame not yet whole.
#[derive(Debug)]
pub struct Feed {
    stream: UnixStream,
    pending: Vec<u8>,
}

impl Feed {
    /// The feed whose frames `stream` carries, which waits for each part
    /// of them at most [`PATIENCE`].
    #[must_use]
    pub fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            pending: Vec::new(),
        }
    }

    /// Every batch of events that waits, asked for and read up to the
    /// empty frame that ends them; those passed on before the ask first,
    /// and those passed on after it that came whole with it -- no
    /// readiness of the connection tells of them again.
    ///
    /// # Errors
    ///
    /// [`Error::Framing`] where the stream fails, [`Error::Varlink`] where
    /// the feed's service does not answer within [`PATIENCE`],
    /// [`Error::Ended`] where it ended the feed, and [`Error::Frame`] for a
    /// frame longer than a batch.
    pub fn waiting(&mut self) -> Result<Vec<Vec<u8>>, Error> {
        (&self.stream).write_all(&[ASK]).map_err(Error::Framing)?;
        let mut batches = Vec::new();
        let mut chunk = vec![0_u8; BATCH];
        loop {
            while let Some(batch) = frame::read(&mut self.pending)? {
                if batch.is_empty() {
                    while let Some(after) = frame::read(&mut self.pending)? {
                        batches.push(after);
                    }
                    return Ok(batches);
                }
                batches.push(batch);
            }
            atomos_varlink::client::ready(
                self.stream.as_fd(),
                PollFlags::IN,
                Instant::now() + PATIENCE,
                PATIENCE,
            )
            .map_err(Error::Varlink)?;
            let read = retry_on_intr(|| atomos_syscall::io::read(&self.stream, &mut chunk))
                .map_err(|errno| Error::Framing(errno.into()))?;
            if read == 0 {
                return Err(Error::Ended);
            }
            self.pending.extend_from_slice(&chunk[..read]);
        }
    }
}

impl AsFd for Feed {
    /// The connection, readable where events were passed on.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixStream;

    use super::Feed;
    use crate::{ASK, frame};

    /// The frames of `batches`, as the feed's service writes them.
    fn framed(batches: &[&[u8]]) -> Vec<u8> {
        let mut written = Vec::new();
        for batch in batches {
            frame::write(&mut written, batch).expect("written to memory");
        }
        written
    }

    /// Requirement: a batch passed on after an answer, read with it, is
    /// taken with it, since nothing makes the connection readable for it
    /// again (decision 0205, point 6). Technique: state transition -- one
    /// passed on before the ask, the answer, one passed on after it, all
    /// in one read. Oracle: the batches in the order the service sent them,
    /// and nothing left behind.
    #[test]
    fn batches_passed_on_around_an_answer_are_taken_with_it() {
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        theirs
            .write_all(&framed(&[b"before", b"", b"after"]))
            .expect("written");
        let mut feed = Feed::new(ours);
        assert_eq!(
            feed.waiting().expect("read"),
            [b"before".to_vec(), b"after".to_vec()]
        );
        assert_eq!(feed.pending, Vec::<u8>::new());
        let mut asked = [0_u8; 1];
        theirs.read_exact(&mut asked).expect("asked");
        assert_eq!(asked, [ASK]);
    }
}
