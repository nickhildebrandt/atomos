// SPDX-License-Identifier: Apache-2.0

//! The helper's side (decision 0350): what every helper does around its
//! own work, written once.
//!
//! A helper takes what its parent handed it as [`crate::parent`] lays it
//! ([`given`]) -- its input at 0, its channel at 1, further inputs from 3
//! on, each of the kind it says --, while a descriptor may still be copied;
//! confines itself first thing after, while it has one thread
//! ([`crate::layers::confine`]); then reads its requests and answers them
//! ([`serve`]) until its parent closes the channel, a request breaks the
//! channel or does not read, or an answer cannot be sent. Then it says why
//! its work ended and exits, which confined is a call off its list: its
//! filter ends it there (decision 0139). It never ends by a choice of its
//! own; its parent ends it.
//!
//! [`main`] is that life whole, for a helper's `main` after its
//! `--version`.

use std::fs::File;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};

use atomos_syscall::io::{Kind, take_counted};

use crate::channel::{Channel, Fault, Messages, Received};
use crate::layers;

/// What a helper was handed.
#[derive(Debug)]
pub struct Given {
    /// Its input, descriptor 0: the file it reads, open as its parent
    /// opened it -- read-only for every helper but the copy's, whose
    /// journal it appends to -- or the null device where its parent handed
    /// none.
    pub input: File,
    /// Its channel to its parent, descriptor 1.
    pub channel: Channel,
    /// Its further inputs, from descriptor 3 on, each of the kind it took
    /// it as.
    pub further: Vec<OwnedFd>,
}

/// What the helper was handed taken, while a descriptor may still be
/// copied: its input and its channel, and `further` inputs, one of each
/// kind, counted by its parent (`atomos_syscall::io::take_counted`).
///
/// # Errors
///
/// What the kernel answered where one could not be copied; one of
/// `further` not handed, or not of its kind.
#[expect(
    clippy::disallowed_methods,
    reason = "standard output is a helper's channel to the program that started it, descriptor 1 of the one map, no person's (CONTRIBUTING.md \u{a7}6b, decision 0350)"
)]
pub fn given(further: &[Kind]) -> Result<Given, io::Error> {
    let input = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let channel = Channel::handed(io::stdout().as_fd().try_clone_to_owned()?);
    let further = if further.is_empty() {
        Vec::new()
    } else {
        take_counted(further).map_err(io::Error::other)?
    };
    Ok(Given {
        input,
        channel,
        further,
    })
}

/// Why a helper's requests ended.
#[derive(Debug, thiserror::Error)]
pub enum Ended<M: std::error::Error + 'static> {
    /// Its parent closed the channel.
    #[error("its parent closed the channel")]
    Closed,
    /// A request was not received, or broke the channel, or does not
    /// read.
    #[error("a request was refused")]
    Refused(#[source] Fault<M>),
    /// An answer could not be sent, or made: why.
    #[error("an answer could not be sent")]
    Unsent(#[source] io::Error),
}

/// Each request of `M` on `channel` received, held to its kind and handed
/// to `answer` with its descriptors, until the parent closes the channel,
/// a request is refused -- one that breaks the channel or does not read
/// ends the work, as its parent never sends one --, or `answer` fails to
/// send its answer: what ended it.
pub fn serve<M: Messages>(
    channel: &Channel,
    mut answer: impl FnMut(Received<M::Message<'_>>) -> Result<(), io::Error>,
) -> Ended<M::Malformed> {
    let mut buffer = vec![0; M::LONGEST];
    loop {
        let frame = match channel.frame(&mut buffer, true) {
            Ok(Some(frame)) => frame,
            Ok(None) => return Ended::Closed,
            Err(errno) => return Ended::Refused(Fault::Channel(errno)),
        };
        let received = match frame.read::<M>(&buffer) {
            Ok(received) => received,
            Err(fault) => return Ended::Refused(fault),
        };
        if let Err(error) = answer(received) {
            return Ended::Unsent(error);
        }
    }
}

/// A helper's life after its `--version`: what it was handed taken
/// ([`given`], `further` its further inputs' kinds), `confine`d -- handed
/// what was taken, none where nothing could be, and answering what the
/// helper reads of it before it is confined, which its list would refuse
/// after --, its `work` done with that, and why the work ended said to the
/// journal under `name` ("the decode helper", [`layers::ended`]); then
/// its exit, which its filter ends. What it was handed is never dropped:
/// closing a descriptor is a call off a helper's list.
pub fn main<T, E: std::error::Error>(
    name: &str,
    further: &[Kind],
    confine: impl FnOnce(Option<&Given>) -> T,
    work: impl FnOnce(&mut Given, T) -> E,
) -> ! {
    let mut given = given(further);
    let read = confine(given.as_ref().ok());
    match &mut given {
        Ok(given) => {
            let failed = work(given, read);
            layers::ended(&format!("{name}'s work ended"), &failed);
        }
        Err(error) => layers::ended(&format!("{name}'s descriptors could not be taken"), error),
    }
    // A confined helper does not end by itself (decision 0139): its exit
    // is a call off its list, and its filter ends it there.
    std::process::exit(0)
}

#[cfg(test)]
mod tests {
    //! A helper's requests served. Technique: state transitions of the
    //! serving loop (each way it ends); oracle: the requests sent.

    use std::os::fd::AsFd as _;

    use atomos_syscall::fs::FileType;
    use atomos_syscall_process::Errno;

    use super::{Ended, serve};
    use crate::channel::{Breach, Channel, Fault, Messages, pair};

    /// A request of the tests': one byte, nought or one, as many regular
    /// files beside it; another byte does not read.
    struct Asked;

    #[derive(Debug, PartialEq, Eq, thiserror::Error)]
    #[error("no request")]
    struct Unasked;

    impl Messages for Asked {
        const LONGEST: usize = 1;
        type Message<'a> = u8;
        type Malformed = Unasked;

        fn read(bytes: &[u8]) -> Result<u8, Unasked> {
            match bytes {
                [byte @ (0 | 1)] => Ok(*byte),
                _ => Err(Unasked),
            }
        }

        fn descriptors(message: &u8) -> &'static [FileType] {
            if *message == 1 {
                &[FileType::RegularFile]
            } else {
                &[]
            }
        }
    }

    /// The requests served on the helper's end of a channel whose parent
    /// sent `requests` and closed it, answered each by its byte: the bytes
    /// and descriptor counts served, and why serving ended.
    fn served(requests: &[&[u8]]) -> (Vec<(u8, usize)>, Ended<Unasked>) {
        let (parent, theirs) = pair().expect("a pair");
        let helper = Channel::handed(theirs);
        let file = tempfile::tempfile().expect("a file");
        for request in requests {
            let descriptors = if request.first() == Some(&1) {
                vec![file.as_fd()]
            } else {
                Vec::new()
            };
            parent.send(request, &descriptors, false).expect("sent");
        }
        drop(parent);
        let mut seen = Vec::new();
        let ended = serve::<Asked>(&helper, |received| {
            seen.push((received.message, received.descriptors.len()));
            Ok(())
        });
        (seen, ended)
    }

    #[test]
    fn requests_are_served_until_the_parent_closes_the_channel() {
        let (seen, ended) = served(&[&[0], &[1], &[0]]);
        assert_eq!(seen, [(0, 0), (1, 1), (0, 0)]);
        assert!(matches!(ended, Ended::Closed));
    }

    #[test]
    fn a_request_that_breaks_the_channel_or_does_not_read_ends_the_work() {
        let (seen, ended) = served(&[&[0], &[0, 0], &[0]]);
        assert_eq!(seen, [(0, 0)]);
        assert!(matches!(
            ended,
            Ended::Refused(Fault::Breach(Breach::Oversized {
                length: 2,
                longest: 1
            }))
        ));
        let (seen, ended) = served(&[&[2]]);
        assert_eq!(seen, []);
        assert!(matches!(ended, Ended::Refused(Fault::Malformed(Unasked))));
    }

    #[test]
    fn an_answer_that_cannot_be_sent_ends_the_work() {
        let (parent, theirs) = pair().expect("a pair");
        let helper = Channel::handed(theirs);
        parent.send(&[0], &[], false).expect("sent");
        let ended = serve::<Asked>(&helper, |_| Err(Errno::PIPE.into()));
        assert!(
            matches!(&ended, Ended::Unsent(error) if error.raw_os_error() == Some(Errno::PIPE.raw_os_error()))
        );
        // A channel that is no socket is refused as the channel's failure.
        let ended = serve::<Asked>(
            &Channel::handed(std::os::fd::OwnedFd::from(
                tempfile::tempfile().expect("a file"),
            )),
            |_| Ok(()),
        );
        assert!(matches!(
            ended,
            Ended::Refused(Fault::Channel(Errno::NOTSOCK))
        ));
    }

    #[test]
    fn why_serving_ended_is_said() {
        assert_eq!(
            Ended::<Unasked>::Closed.to_string(),
            "its parent closed the channel"
        );
        assert_eq!(
            Ended::<Unasked>::Refused(Fault::Malformed(Unasked)).to_string(),
            "a request was refused"
        );
        assert_eq!(
            Ended::<Unasked>::Unsent(Errno::PIPE.into()).to_string(),
            "an answer could not be sent"
        );
    }
}
