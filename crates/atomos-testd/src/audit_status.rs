// SPDX-License-Identifier: Apache-2.0

//! The kernel's audit status as the refusals' claim reads it
//! ([`crate::refusals`]): the question framed and its answer read by
//! atomos-netlink's audit family, put to the kernel over `NETLINK_AUDIT`
//! by atomos-syscall's one bounded question.

use std::time::Duration;

use atomos_netlink::audit;
use atomos_syscall_process::Errno;

/// The kernel's audit status, waited for `patience` at most: the question
/// framed and its answer read by atomos-netlink's audit family, put to the
/// kernel over `NETLINK_AUDIT` by atomos-syscall.
///
/// # Errors
///
/// What the kernel answered -- `EPERM` without `CAP_AUDIT_CONTROL`,
/// `ECONNREFUSED` outside the first user namespace, `ETIMEDOUT` where no
/// answer came within `patience` --, an answer that is no status, and
/// `EPROTO` for one of another question.
pub(crate) fn audit_status(patience: Duration) -> Result<audit::Status, std::io::Error> {
    let mut requests = atomos_netlink::Requests::default();
    let request = audit::request(&mut requests);
    let mut answer = [0_u8; 256];
    let came = atomos_syscall::net::netlink::asked(
        atomos_syscall::net::netlink::AUDIT,
        request.bytes(),
        &mut answer,
        patience,
    )?;
    status_answered(&request, answer.get(..came.length).unwrap_or_default())
}

/// The status `datagram`, the kernel's answer to `request`, says.
///
/// # Errors
///
/// The kernel's refusal, an answer that is no status, and `EPROTO` for one
/// of another question.
fn status_answered(
    request: &atomos_netlink::Request,
    datagram: &[u8],
) -> Result<audit::Status, std::io::Error> {
    audit::read(&mut request.answer(), datagram)?
        .ok_or(Errno::PROTO)
        .map_err(std::io::Error::from)
}

#[cfg(test)]
mod tests {
    use atomos_netlink::audit::Status;

    /// Verifies: M4.97 (the kernel's count of lost records read).
    /// Technique: partition over the answers to the question (its status,
    /// another question's, a refusal). Oracle: specification -- netlink(7):
    /// an answer carries its question's sequence, and an `NLMSG_ERROR` a
    /// negated errno; `struct audit_status` of `include/uapi/linux/audit.h`.
    /// A test runs without `CAP_AUDIT_CONTROL`, so the kernel's answer
    /// alone never shows the status read.
    #[test]
    fn an_answer_is_its_status_another_question_s_is_eproto_and_a_refusal_its_errno() {
        let mut requests = atomos_netlink::Requests::default();
        let request = atomos_netlink::audit::request(&mut requests);
        let answer = |kind: u16, sequence: u32, body: &[u32]| {
            let length = u32::try_from(16 + 4 * body.len()).expect("short");
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&length.to_ne_bytes());
            bytes.extend_from_slice(&kind.to_ne_bytes());
            bytes.extend_from_slice(&[0; 2]);
            bytes.extend_from_slice(&sequence.to_ne_bytes());
            bytes.extend_from_slice(&[0; 4]);
            for word in body {
                bytes.extend_from_slice(&word.to_ne_bytes());
            }
            bytes
        };
        // `mask`, `enabled`, `failure`, `pid`, `rate_limit`,
        // `backlog_limit`, `lost`, `backlog`.
        let words = [0, 1, 1, 0, 0, 64, 3, 2];
        let status = super::status_answered(
            &request,
            &answer(atomos_netlink::audit::GET, request.sequence(), &words),
        );
        assert_eq!(
            status.ok(),
            Some(Status {
                enabled: 1,
                failure: 1,
                pid: 0,
                rate_limit: 0,
                backlog_limit: 64,
                lost: 3,
                backlog: 2,
            })
        );
        let other = super::status_answered(
            &request,
            &answer(
                atomos_netlink::audit::GET,
                request.sequence().wrapping_add(1),
                &words,
            ),
        );
        assert_eq!(
            other
                .as_ref()
                .map_err(atomos_syscall_process::Errno::from_io_error)
                .err(),
            Some(Some(atomos_syscall_process::Errno::PROTO)),
            "{other:?}"
        );
        let refused = super::status_answered(
            &request,
            &answer(
                // `NLMSG_ERROR`, its error `EPERM` negated, then the
                // question's header.
                2,
                request.sequence(),
                &[
                    u32::from_ne_bytes(
                        (-atomos_syscall_process::Errno::PERM.raw_os_error()).to_ne_bytes(),
                    ),
                    0,
                    0,
                    0,
                    0,
                ],
            ),
        );
        assert_eq!(
            refused
                .as_ref()
                .map_err(atomos_syscall_process::Errno::from_io_error)
                .err(),
            Some(Some(atomos_syscall_process::Errno::PERM)),
            "{refused:?}"
        );
    }

    /// Verifies: M4.97 (the kernel's count of lost records read). Technique:
    /// the kernel itself as the oracle. Oracle: specification --
    /// `audit_netlink_ok` in the kernel's `kernel/audit.c`: a process with
    /// `CAP_AUDIT_CONTROL` in the first user and PID namespaces is answered
    /// its status, one without it refused with `EPERM`, one outside the
    /// first user namespace with `ECONNREFUSED`; a test runs as either.
    #[test]
    fn the_kernel_answers_its_audit_status_or_refuses_it_without_the_right() {
        let asked = super::audit_status(atomos_testkit::timeout::Timeout::Answer.duration());
        assert!(
            asked.as_ref().map_or_else(
                |error| matches!(
                    atomos_syscall_process::Errno::from_io_error(error),
                    Some(
                        atomos_syscall_process::Errno::PERM
                            | atomos_syscall_process::Errno::CONNREFUSED
                    )
                ),
                |_| true,
            ),
            "{asked:?}"
        );
    }
}
