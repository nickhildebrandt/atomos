// SPDX-License-Identifier: Apache-2.0

//! What a person at a terminal reads: the controlling side of a
//! pseudo-terminal a test's command was given, read until a question shows.

use atomos_testkit::timeout::Timeout;

/// What `controller`, a pseudo-terminal's controlling side, shows, added to
/// `shown` until `question` is in it -- what a person reads before they
/// type -- or, with none, until the terminal's other side is closed by
/// every process that had it: within the bound of a start.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
pub(crate) fn shown_on(controller: &mut std::fs::File, question: Option<&str>, shown: &mut String) {
    use std::io::Read as _;

    use atomos_syscall::event::{PollFd, PollFlags, poll};

    let deadline = std::time::Instant::now() + Timeout::Start.duration();
    let mut bytes = [0_u8; 1024];
    while !question.is_some_and(|question| shown.contains(question)) {
        let ready = atomos_testkit::polled::within(deadline, |left| {
            poll(&mut [PollFd::new(&*controller, PollFlags::IN)], Some(left))
        })
        .expect("polled");
        assert_eq!(ready, 1, "{question:?} not shown within the bound: {shown}");
        match controller.read(&mut bytes) {
            Ok(0) => break,
            Ok(read) => shown.push_str(&String::from_utf8_lossy(&bytes[..read])),
            // pts(4): the other side closed by all that had it.
            Err(error)
                if question.is_none()
                    && atomos_syscall_process::Errno::from_io_error(&error)
                        == Some(atomos_syscall_process::Errno::IO) =>
            {
                break;
            }
            Err(error) => panic!(
                "{question:?} not shown: {}: {shown}",
                atomos_error::said(&error)
            ),
        }
    }
}
