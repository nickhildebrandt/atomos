// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! One descriptor waited for once, within a time, on a loop of its own:
//! the wait of a program that waits for one descriptor at a time -- a
//! request's answer, the next connection before its watchdog's beat -- and
//! holds no loop to insert it in, so that it keeps no poll of its own
//! (decision 0149, decision 0279 §2, D-20261226-2153).

use std::convert::Infallible;
use std::os::fd::AsFd;
use std::time::Duration;

use crate::{Error, EventLoop, Generic, Interest, PostAction, Readiness};

/// What `file` became ready for of `interest` within `longest` -- for ever,
/// where none --, a hang-up or a failure among it: [`Readiness::EMPTY`]
/// where the time ran out first. A signal's handler that runs meanwhile
/// does not end the wait: it goes on with the time left.
///
/// The loop waits on a second descriptor of the same open file, made and
/// closed with it, so that the caller keeps its own as it is.
///
/// # Errors
///
/// [`Error::Kernel`] where the second descriptor, the loop's epoll
/// instance or its wait cannot be made.
pub fn ready_within(
    file: impl AsFd,
    interest: Interest,
    longest: Option<Duration>,
) -> Result<Readiness, Error> {
    let file = atomos_syscall::io::dup(file).map_err(Error::kernel("fcntl"))?;
    let mut waiting: EventLoop<Readiness> = EventLoop::new()?;
    waiting.handle().insert_source(
        Generic::<_, Infallible>::with_interest(file, interest),
        |readiness, told: &mut Readiness| {
            *told = readiness;
            Ok(PostAction::Remove)
        },
    )?;
    let mut told = Readiness::EMPTY;
    waiting.dispatch(longest, &mut told)?;
    Ok(told)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use super::ready_within;
    use crate::{Interest, Readiness};

    /// Verifies: REQ-SERVING-1. Technique: state-transition. Oracle:
    /// specification. A socket with nothing to read is told nothing once
    /// its time is out; one written to is told readable at once, and its
    /// holder's descriptor stays open; one whose peer closed
    /// is told hung up.
    #[test]
    fn one_descriptor_is_told_ready_within_its_time_or_nothing() {
        let (mut near, far) = UnixStream::pair().expect("a pair");
        let none = ready_within(&far, Interest::READ, Some(Duration::ZERO));
        assert_eq!(none.ok(), Some(Readiness::EMPTY));
        near.write_all(b"1").expect("written");
        let told = ready_within(&far, Interest::READ, None).expect("waited");
        assert!(told.readable, "{told:?}");
        let again = ready_within(&far, Interest::READ, Some(Duration::ZERO)).expect("waited");
        assert!(again.readable, "{again:?}");
        drop(near);
        let closed = ready_within(&far, Interest::READ, None).expect("waited");
        assert!(closed.hung_up || closed.readable, "{closed:?}");
    }
}
