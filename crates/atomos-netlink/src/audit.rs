// SPDX-License-Identifier: Apache-2.0

//! The kernel's audit subsystem over `NETLINK_AUDIT`: its status, as
//! `AUDIT_GET` answers it (`include/uapi/linux/audit.h`, `struct
//! audit_status`) -- among it how many records the kernel lost, which no
//! reader of its log sees otherwise.
//!
//! The request is framed and the answer read as every family's
//! ([`Requests::framed`], [`Answer::read`]): a frame's length is held to
//! its header's size and to the bytes received before any field is read,
//! no field is read past it, and a refusal is netlink's error message, its
//! code bounded to an errno. The socket is the caller's (decision 0125):
//! one of `atomos_syscall::net::netlink::AUDIT`, the request's bytes sent
//! on it, the answer's read from it.
//!
//! The kernel answers only a process that holds `CAP_AUDIT_CONTROL` in the
//! first user namespace and runs in the first PID namespace
//! (`audit_netlink_ok` in `kernel/audit.c`): any other is refused, and the
//! refusal is its answer. It sends the status from a thread of its own,
//! after the request was taken, so its caller waits for it within a bound;
//! a refusal comes at once.

use netlink_packet_core::{DecodeError, NetlinkDeserializable, NetlinkHeader, NetlinkSerializable};

use crate::{Answer, Error, Request, Requests};

/// `AUDIT_GET`: the kernel's audit status, asked and answered.
pub const GET: u16 = 1000;

/// The request of the status, `AUDIT_GET`, which carries nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Get;

impl NetlinkSerializable for Get {
    fn message_type(&self) -> u16 {
        GET
    }

    fn buffer_len(&self) -> usize {
        0
    }

    fn serialize(&self, _buffer: &mut [u8]) {}
}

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

impl NetlinkDeserializable for Status {
    type Error = DecodeError;

    /// The status a message of the type `AUDIT_GET` carries, its payload
    /// `struct audit_status`'s words in the machine's order: `mask`, then
    /// the seven read; a newer kernel's fields after them passed over.
    fn deserialize(header: &NetlinkHeader, payload: &[u8]) -> Result<Self, DecodeError> {
        if header.message_type != GET {
            return Err(DecodeError::from(
                "an audit message of another type than the status",
            ));
        }
        let mut words = payload
            .as_chunks::<4>()
            .0
            .iter()
            .map(|word| u32::from_ne_bytes(*word))
            .skip(1);
        let mut next = || {
            words
                .next()
                .ok_or_else(|| DecodeError::from("an audit status shorter than its fields"))
        };
        Ok(Self {
            enabled: next()?,
            failure: next()?,
            pid: next()?,
            rate_limit: next()?,
            backlog_limit: next()?,
            lost: next()?,
            backlog: next()?,
        })
    }
}

/// The request of the kernel's audit status, framed as the next of
/// `requests`: its bytes to send, and its answer to read.
#[must_use]
pub fn request(requests: &mut Requests) -> Request {
    requests.framed(Get, 0)
}

/// The status one datagram of the answer to a status request says, read
/// by `answer`; none where the datagram holds nothing of it.
///
/// # Errors
///
/// [`Error::Refused`] for the kernel's refusal -- `EPERM` for a process
/// without `CAP_AUDIT_CONTROL`, `ECONNREFUSED` outside the first user
/// namespace --; [`Error::Undecodable`] for bytes that are no netlink
/// messages, a message of the answer that is no status, or a code no errno
/// is.
pub fn read(answer: &mut Answer, datagram: &[u8]) -> Result<Option<Status>, Error> {
    let mut status = None;
    answer.read(datagram, |read: Status| status = Some(read))?;
    Ok(status)
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{NLMSG_ERROR, NetlinkBuffer};

    use super::{GET, Status};
    use crate::{Error, Requests};

    /// The bytes of `struct audit_status` up to and with `backlog`, the
    /// fields every kernel since 2.6 answers.
    const STATUS: usize = 32;

    /// A message of the kernel's of `kind`, numbered `sequence`, then
    /// `body`; its length field `length` where given, else its own.
    fn message(kind: u16, sequence: u32, body: &[u8], length: Option<u32>) -> Vec<u8> {
        let own = u32::try_from(16 + body.len()).expect("short");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&length.unwrap_or(own).to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(&[0; 2]);
        bytes.extend_from_slice(&sequence.to_ne_bytes());
        bytes.extend_from_slice(&[0; 4]);
        bytes.extend_from_slice(body);
        bytes
    }

    /// `struct audit_status`'s words: `mask`, `enabled`, `failure`, `pid`,
    /// `rate_limit`, `backlog_limit`, `lost`, `backlog`, then the fields
    /// newer kernels add.
    fn words() -> Vec<u8> {
        [0_u32, 1, 1, 0, 0, 64, 3, 2, 0, 60_000, 0]
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect()
    }

    /// The status [`words`] says.
    const SAID: Status = Status {
        enabled: 1,
        failure: 1,
        pid: 0,
        rate_limit: 0,
        backlog_limit: 64,
        lost: 3,
        backlog: 2,
    };

    /// Verifies: M4.97 (the kernel's count of lost records read),
    /// REQ-NETLINK-1, REQ-NETLINK-2, REQ-NETLINK-3. Technique: partition over
    /// the kernel's answers. Oracle: specification -- `struct audit_status`
    /// of `include/uapi/linux/audit.h`, and netlink(7)'s `NLMSG_ERROR` with
    /// a negated errno.
    #[test]
    fn a_status_reads_as_the_kernel_lays_it_out_and_a_refusal_as_its_errno() {
        use linux_raw_sys::ptrace as kernel;
        assert_eq!(u32::from(GET), kernel::AUDIT_GET);
        assert_eq!(words().len(), size_of::<kernel::audit_status>());
        let mut requests = Requests::default();
        let request = super::request(&mut requests);
        let sequence = request.sequence();
        let buffer = NetlinkBuffer::new_checked(request.bytes()).expect("a frame");
        assert_eq!(
            (buffer.message_type(), buffer.length(), buffer.flags()),
            (GET, 16, 1)
        );
        let read = |datagram: &[u8]| super::read(&mut request.answer(), datagram);
        assert_eq!(
            read(&message(GET, sequence, &words(), None)).ok(),
            Some(Some(SAID))
        );
        // The fields of the oldest kernels alone are enough.
        assert_eq!(
            read(&message(GET, sequence, &words()[..STATUS], None)).ok(),
            Some(Some(SAID))
        );
        // Another request's answer, or an announcement, is none of it.
        assert_eq!(
            read(&message(GET, sequence + 1, &words(), None)).ok(),
            Some(None)
        );
        let refused = [(-libc::EPERM).to_ne_bytes().as_slice(), &[0; 16]].concat();
        let refusal = read(&message(NLMSG_ERROR, sequence, &refused, None));
        assert_eq!(
            refusal.as_ref().map_err(Error::errno).err(),
            Some(Some(libc::EPERM))
        );
    }

    /// Verifies: M4.97, REQ-NETLINK-4. Technique: boundary (a frame's length
    /// nought, fifteen, sixteen, one past its bytes, the largest; a status one
    /// byte short) and partition (an error code that is positive, the least
    /// `i32`; a message of another type than the status). Oracle: specification
    /// -- netlink(7): a message is its `nlmsg_len` bytes, at least its header,
    /// within the datagram; an `NLMSG_ERROR` carries a negated errno. Each is
    /// refused as no status, where the reader archreview-r113 measured answered
    /// a status or aborted.
    #[test]
    fn a_frame_whose_length_or_code_is_none_is_refused() {
        let mut requests = Requests::default();
        let request = super::request(&mut requests);
        let sequence = request.sequence();
        let read = |datagram: &[u8]| super::read(&mut request.answer(), datagram);
        let whole = u32::try_from(16 + words().len()).expect("short");
        for length in [0, 15, whole + 1, u32::MAX] {
            assert!(
                matches!(
                    read(&message(GET, sequence, &words(), Some(length))),
                    Err(Error::Undecodable)
                ),
                "a length of {length}"
            );
        }
        // A header alone says no status.
        assert!(matches!(
            read(&message(GET, sequence, &[], Some(16))),
            Err(Error::Undecodable)
        ));
        // Nor does a message of another type, whatever it holds.
        assert!(matches!(
            read(&message(GET + 1, sequence, &words(), None)),
            Err(Error::Undecodable)
        ));
        assert!(matches!(
            read(&message(GET, sequence, &words()[..STATUS - 1], None)),
            Err(Error::Undecodable)
        ));
        for code in [1, i32::MIN] {
            let said = [code.to_ne_bytes().as_slice(), &[0; 16]].concat();
            assert!(
                matches!(
                    read(&message(NLMSG_ERROR, sequence, &said, None)),
                    Err(Error::Undecodable)
                ),
                "a code of {code}"
            );
        }
        assert_eq!(read(&[]).ok(), Some(None));
    }
}
