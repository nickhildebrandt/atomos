// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The kernel's audit subsystem over `NETLINK_AUDIT`: its status, as
//! `AUDIT_GET` answers it (`include/uapi/linux/audit.h`, `struct
//! audit_status`) -- among it how many records the kernel lost, which no
//! reader of its log sees otherwise.
//!
//! The kernel answers only a process that holds `CAP_AUDIT_CONTROL` in the
//! first user namespace and runs in the first PID namespace
//! (`kernel/audit.c`, `audit_netlink_ok`): any other is refused, and the
//! refusal is its answer here. It sends the status from a thread of its own
//! (`audit_send_reply`), after the request was taken, so it is waited for,
//! within a bound; a refusal comes at once, as netlink's error message.

use std::os::fd::{AsFd, BorrowedFd};
use std::time::Duration;

use atomos_syscall_process::Errno;

use super::{AUDIT, SocketAddrNetlink};
use crate::event::{PollFd, PollFlags};
use crate::net::{RecvFlags, Waiting};

/// `AUDIT_GET`: the kernel's audit status, asked and answered.
pub const GET: u16 = 1000;

/// `NLMSG_ERROR`: netlink's answer that a request failed, or its
/// acknowledgement.
const ERROR: u16 = 2;

/// `NLM_F_REQUEST`.
const REQUEST: u16 = 1;

/// The bytes of `struct nlmsghdr`.
const HEADER: usize = 16;

/// [`HEADER`], as the header's own length field holds it.
const HEADER_LENGTH: u32 = 16;
const _: () = assert!(HEADER_LENGTH as usize == HEADER);

/// The bytes of `struct audit_status` up to and with `backlog`, the
/// fields every kernel since 2.6 answers.
const STATUS: usize = 32;

/// The kernel's audit status: what `AUDIT_GET` answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// Whether auditing is on: 0 off, 1 on, 2 on and locked.
    pub enabled: u32,
    /// What the kernel does when it loses a record: 0 nothing, 1 says so
    /// in its log, 2 panics.
    pub failure: u32,
    /// The audit daemon's process, 0 where none is registered.
    pub pid: u32,
    /// The most records a second, 0 for no limit.
    pub rate_limit: u32,
    /// The most records waiting for `kauditd`.
    pub backlog_limit: u32,
    /// How many records the kernel lost since it started: dropped at a
    /// full backlog, above the rate limit, or past its queue for a daemon.
    pub lost: u32,
    /// How many records wait for `kauditd` now.
    pub backlog: u32,
}

/// The kernel's audit status, waited for `patience` at most.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] for a process without
/// `CAP_AUDIT_CONTROL`, `ECONNREFUSED` outside the first user namespace,
/// [`Errno::TIMEDOUT`] where no answer came within `patience`, and
/// [`Errno::PROTO`] for an answer that is no status.
#[expect(
    clippy::disallowed_methods,
    reason = "asks the kernel's audit family for its status, a netlink request (ci/raw-datagram-senders.tsv)"
)]
pub fn status(patience: Duration) -> Result<Status, Errno> {
    let socket = super::socket(AUDIT, Waiting::Returns)?;
    let kernel = SocketAddrNetlink::new(0, 0);
    let mut request = Vec::with_capacity(HEADER);
    // Its length: the header alone.
    request.extend_from_slice(&HEADER_LENGTH.to_ne_bytes());
    request.extend_from_slice(&GET.to_ne_bytes());
    request.extend_from_slice(&REQUEST.to_ne_bytes());
    request.extend_from_slice(&1_u32.to_ne_bytes());
    request.extend_from_slice(&0_u32.to_ne_bytes());
    crate::net::sendto(&socket, &request, &kernel)?;
    heard(socket.as_fd(), patience)
}

/// The kernel's answer on `socket`, waited for `patience` at most.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-syscall's own wait, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
)]
fn heard(socket: BorrowedFd<'_>, patience: Duration) -> Result<Status, Errno> {
    let mut watched = [PollFd::new(&socket, PollFlags::IN)];
    if crate::event::poll(&mut watched, Some(&patience.into()))? == 0 {
        return Err(Errno::TIMEDOUT);
    }
    let mut answer = [0_u8; 256];
    let (put, _) = crate::net::recv(socket, &mut answer, RecvFlags::empty())?;
    answered(answer.get(..put).unwrap_or_default())
}

/// The status a message of the kernel's answers, or the error it says.
fn answered(message: &[u8]) -> Result<Status, Errno> {
    let word = |at: usize| -> Option<u32> {
        message
            .get(at..at + 4)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u32::from_ne_bytes)
    };
    let kind = message
        .get(4..6)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u16::from_ne_bytes);
    match kind {
        Some(ERROR) => {
            let error = word(HEADER).ok_or(Errno::PROTO)?.cast_signed();
            Err(if error < 0 {
                Errno::new(error.saturating_neg()).unwrap_or(Errno::PROTO)
            } else {
                Errno::PROTO
            })
        }
        Some(GET) if message.len() >= HEADER + STATUS => {
            let field = |index: usize| word(HEADER + 4 * index).ok_or(Errno::PROTO);
            Ok(Status {
                enabled: field(1)?,
                failure: field(2)?,
                pid: field(3)?,
                rate_limit: field(4)?,
                backlog_limit: field(5)?,
                lost: field(6)?,
                backlog: field(7)?,
            })
        }
        _ => Err(Errno::PROTO),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_syscall_process::Errno;

    use super::{GET, HEADER, Status, answered};

    /// A message of the kernel's: `struct nlmsghdr` of `kind`, then `body`.
    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        let length = u32::try_from(HEADER + body.len()).expect("short");
        bytes.extend_from_slice(&length.to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(&[0; 10]);
        bytes.extend_from_slice(body);
        bytes
    }

    /// Verifies: M4.97 (the kernel's count of lost records read). Technique:
    /// partition over the kernel's answers. Oracle: `struct audit_status`
    /// of `include/uapi/linux/audit.h`, and netlink(7)'s `NLMSG_ERROR`.
    #[test]
    fn a_status_reads_as_the_kernel_lays_it_out_and_an_error_as_its_errno() {
        use linux_raw_sys::ptrace as kernel;
        assert_eq!(u32::from(GET), kernel::AUDIT_GET);
        assert_eq!(u32::from(super::ERROR), linux_raw_sys::netlink::NLMSG_ERROR);
        assert_eq!(size_of::<linux_raw_sys::netlink::nlmsghdr>(), HEADER);
        // mask, enabled, failure, pid, rate_limit, backlog_limit, lost,
        // backlog, then the fields newer kernels add.
        let words: Vec<u8> = [0_u32, 1, 1, 0, 0, 64, 3, 2, 0, 60_000, 0]
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect();
        assert_eq!(words.len(), size_of::<kernel::audit_status>());
        assert_eq!(
            answered(&message(GET, &words)),
            Ok(Status {
                enabled: 1,
                failure: 1,
                pid: 0,
                rate_limit: 0,
                backlog_limit: 64,
                lost: 3,
                backlog: 2,
            })
        );
        // The fields of the oldest kernels alone are enough.
        assert_eq!(answered(&message(GET, &words[..32])).map(|s| s.lost), Ok(3));
        let refused = (-libc::EPERM).to_ne_bytes();
        assert_eq!(answered(&message(2, &refused)), Err(Errno::PERM));
        // An acknowledgement, a status cut short, another message, nothing.
        assert_eq!(
            answered(&message(2, &0_i32.to_ne_bytes())),
            Err(Errno::PROTO)
        );
        assert_eq!(answered(&message(2, &[])), Err(Errno::PROTO));
        assert_eq!(answered(&message(GET, &words[..31])), Err(Errno::PROTO));
        assert_eq!(answered(&message(1001, &words)), Err(Errno::PROTO));
        assert_eq!(answered(&[]), Err(Errno::PROTO));
    }

    /// Verifies: M4.97. Technique: the kernel itself as the oracle. A test
    /// runs without `CAP_AUDIT_CONTROL` in the first user namespace, or with
    /// it as root: the kernel answers a status, or refuses, and either is
    /// read -- never a wait past the bound or a message unread.
    #[test]
    fn the_kernel_answers_a_status_or_refuses_one_without_the_right() {
        let answered = super::status(atomos_testkit::timeout::Timeout::Answer.duration());
        assert!(
            matches!(answered, Ok(_) | Err(Errno::PERM | Errno::CONNREFUSED)),
            "{answered:?}"
        );
    }

    /// Verifies: M4.97 (every wait has a bound). Technique: boundary (no
    /// answer within no patience). Oracle: poll(2) returns 0 when nothing
    /// came within the timeout.
    #[test]
    fn a_socket_the_kernel_never_answers_on_is_waited_for_within_the_bound_alone() {
        use std::os::fd::AsFd as _;
        let socket = crate::net::netlink::socket(super::AUDIT, crate::net::Waiting::Returns)
            .expect("an audit socket");
        assert_eq!(
            super::heard(socket.as_fd(), Duration::ZERO),
            Err(Errno::TIMEDOUT)
        );
    }
}
