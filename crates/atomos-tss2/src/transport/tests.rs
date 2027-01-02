// SPDX-License-Identifier: Apache-2.0

//! The transport's tests: its framing of a message, against the bounds its
//! header gives and read in any pieces; the receive's contract of TCG's
//! TCTI specification, over a device a test answers for; its faults, each
//! by its name, closing the channel; and each channel's descriptor closed
//! in a program started during a command, with its breaker -- a module of
//! their own, as the transport's file would pass its length with them.

use std::io::{ErrorKind, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

use proptest::prelude::*;

use super::{Fault, Malformed, Message, Progress, Received, Transport, Wait, read, read_on};
use crate::Transmission;

/// `TPM2_ReadClock`: `TPM_ST_NO_SESSIONS`, ten bytes, `TPM_CC_ReadClock`.
const READ_CLOCK: [u8; 10] = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x81];

/// A response of ten bytes: `TPM_ST_NO_SESSIONS`, `TPM_RC_SUCCESS`.
const SUCCESS: [u8; 10] = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0];

/// A message of `length` bytes its header declares so, its code and body
/// `fill`.
fn declared(length: u32, fill: u8) -> Vec<u8> {
    let mut message = vec![fill; usize::try_from(length).expect("a length")];
    message.splice(
        ..6,
        [[0x80, 0x01].as_slice(), &length.to_be_bytes()].concat(),
    );
    message
}

/// A transport over a device that is one end of a socket pair, and the
/// other end, where the test plays the TPM.
fn paired() -> (Transport, UnixStream) {
    let (ours, theirs) = UnixStream::pair().expect("a socket pair");
    (over(ours), theirs)
}

/// A transport over `ours`, standing where a device would.
fn over(ours: UnixStream) -> Transport {
    Transport::over(std::fs::File::from(OwnedFd::from(ours)))
}

/// A source that hands its bytes on in pieces of the `lengths` it is given, its
/// reads taking them one after another and from the first again when they
/// run out, never more than it is asked for -- and, where it `waits`,
/// answering `WouldBlock` before each piece, as a channel that may not wait
/// and finds nothing yet; and how many it handed.
struct Pieces<'a> {
    bytes: &'a [u8],
    lengths: Vec<usize>,
    reads: usize,
    handed: usize,
    waits: bool,
    waited: bool,
}

impl std::io::Read for Pieces<'_> {
    fn read(&mut self, into: &mut [u8]) -> Result<usize, std::io::Error> {
        if self.waits && !self.waited {
            self.waited = true;
            return Err(ErrorKind::WouldBlock.into());
        }
        self.waited = false;
        let piece = self
            .lengths
            .get(self.reads % self.lengths.len().max(1))
            .copied()
            .unwrap_or(usize::MAX);
        self.reads += 1;
        let left = self.bytes.get(self.handed..).unwrap_or_default();
        let count = piece.max(1).min(into.len()).min(left.len());
        into[..count].copy_from_slice(&left[..count]);
        self.handed += count;
        Ok(count)
    }
}

/// `bytes` handed in `pieces`, read as a transport's receive reads them:
/// by [`read_on`], called again after each time it found nothing yet where
/// the source `waits` -- what it answered, and how many bytes it took.
fn read_in(bytes: &[u8], pieces: Vec<usize>, waits: bool) -> (Result<Vec<u8>, Fault>, usize) {
    let mut source = Pieces {
        bytes,
        lengths: pieces,
        reads: 0,
        handed: 0,
        waits,
        waited: false,
    };
    let mut message = Message::new();
    let answered = loop {
        match read_on(&mut message, &mut source) {
            Ok(Progress::Whole) => break Ok(message.bytes().to_vec()),
            Ok(Progress::More) => {}
            Err(fault) => break Err(fault),
        }
    };
    (answered, source.handed)
}

/// Verifies: REQ-TPM-40 (a response's length bounded before it is
/// believed). Technique: partition -- nothing, a header cut short, a size
/// below the header and one past the most, a whole message and one with
/// bytes after it. Oracle: TPM 2.0 Part 1, section 18's header, and
/// tpm2-tss's `TPM2_MAX_RESPONSE_SIZE`.
#[test]
fn a_message_is_read_within_its_bounds_or_refused_by_name() {
    let refused = |bytes: &[u8]| read(&mut &bytes[..]).expect_err("refused");
    assert_eq!(refused(&[]), Fault::Answer(Malformed::Closed));
    assert_eq!(
        refused(&SUCCESS[..7]),
        Fault::Answer(Malformed::Partial { after: 7 })
    );
    assert_eq!(
        refused(&declared(9, 0)),
        Fault::Answer(Malformed::Short { declared: 9 })
    );
    assert_eq!(
        refused(&declared(4097, 0)),
        Fault::Answer(Malformed::Longer {
            declared: 4097,
            most: 4096
        })
    );
    let most = declared(4096, 7);
    assert_eq!(read(&mut &most[..]), Ok(most.clone()));
    let (read, taken) = read_in(
        &[SUCCESS.as_slice(), &[1, 2, 3]].concat(),
        vec![usize::MAX],
        false,
    );
    assert_eq!(
        (read, taken),
        (Ok(SUCCESS.to_vec()), 10),
        "no byte past its size"
    );
    assert_eq!(
        Fault::Answer(Malformed::Longer {
            declared: 4097,
            most: 4096
        })
        .to_string(),
        "the answer: a size of 4097 bytes, beyond the 4096 a message may be"
    );
}

/// Verifies: REQ-TPM-40. Technique: partition -- a command whole, cut short,
/// and with a byte after its size. Oracle: TPM 2.0 Part 1, section 18.
#[test]
fn a_command_is_taken_whole_as_its_header_sizes_it() {
    assert_eq!(
        Message::whole(&READ_CLOCK).map(|whole| whole.bytes().to_vec()),
        Ok(READ_CLOCK.to_vec())
    );
    assert_eq!(
        Message::whole(&READ_CLOCK[..9]).err(),
        Some(Malformed::Partial { after: 9 })
    );
    assert_eq!(
        Message::whole(&[READ_CLOCK.as_slice(), &[0]].concat()).err(),
        Some(Malformed::Beyond {
            declared: 10,
            length: 11
        })
    );
    let mut message = Message::default();
    assert_eq!(message.room().len(), 6, "the size first");
    message.room()[..6].copy_from_slice(&declared(12, 0)[..6]);
    assert_eq!(message.took(6), Ok(Progress::More));
    assert_eq!(message.room().len(), 6, "then up to its size");
    assert!(format!("{message:?}").starts_with("Message { held: 6"));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TPM-40. Technique: property -- any bytes, a message of
    /// any body with bytes after it, each handed in pieces of any lengths,
    /// with or without a read that finds nothing yet before each piece,
    /// read as a transport's receive reads them. Oracle: the same bytes
    /// handed whole to [`read`]: the same message or the same fault, and no
    /// byte taken past the message's size.
    #[test]
    fn any_split_of_a_response_into_reads_gives_the_same_answer(
        bytes in prop_oneof![
            prop::collection::vec(any::<u8>(), 0..64),
            (prop::collection::vec(any::<u8>(), 0..300), prop::collection::vec(any::<u8>(), 0..8))
                .prop_map(|(body, after)| {
                    let length = u32::try_from(body.len() + 10).expect("a length");
                    [declared(length, 0).get(..10).unwrap_or_default(), &body, &after].concat()
                }),
        ],
        pieces in prop::collection::vec(1_usize..40, 1..12),
        waits in any::<bool>(),
    ) {
        let mut source = &bytes[..];
        let whole = read(&mut source);
        let taken_whole = bytes.len() - source.len();
        let (split, taken) = read_in(&bytes, pieces, waits);
        prop_assert_eq!(&split, &whole);
        prop_assert_eq!(taken, taken_whole);
        if let Ok(message) = whole {
            prop_assert_eq!(message.as_slice(), bytes.get(..taken).unwrap_or_default());
        }
    }
}

/// Verifies: REQ-TPM-40. Technique: a worked example over a device the test
/// answers for: a command sent whole, its response's size asked, then a
/// buffer too short for it, then one long enough; the next command after
/// it. Oracle: TCG's TCTI specification, `receive`'s size query and
/// `TSS2_TCTI_RC_INSUFFICIENT_BUFFER`, the response kept until handed.
#[test]
fn a_response_is_kept_until_a_buffer_long_enough_takes_it() {
    let (mut transport, mut tpm) = paired();
    transport.transmit(&READ_CLOCK).expect("sent");
    assert_eq!(read(&mut tpm), Ok(READ_CLOCK.to_vec()));
    let answer = declared(14, 3);
    tpm.write_all(&answer).expect("answered");
    assert_eq!(transport.receive(None, Wait::Block), Ok(Received::Kept(14)));
    let mut short = [0; 13];
    assert_eq!(
        transport.receive(Some(&mut short), Wait::Block),
        Ok(Received::Kept(14))
    );
    let mut long = [0; 20];
    assert_eq!(
        transport.receive(Some(&mut long), Wait::Block),
        Ok(Received::Handed(14))
    );
    assert_eq!(long[..14], answer[..]);
    transport.transmit(&READ_CLOCK).expect("the next command");
    assert_eq!(transport.answered(), None);
}

/// Verifies: REQ-TPM-40. Technique: a worked example -- a receive that
/// may not wait, over a descriptor that answers at once (one end of a
/// socket pair, not blocking, where a device's answer is whole before its
/// write returns): before any byte of the response, after part of it, and
/// once it is whole. Oracle: TCG's TCTI specification, `receive`'s timeout
/// and `TSS2_TCTI_RC_TRY_AGAIN`, what came kept for the next.
#[test]
fn a_receive_that_may_not_wait_keeps_what_came_for_the_next() {
    let (ours, mut tpm) = UnixStream::pair().expect("a socket pair");
    ours.set_nonblocking(true).expect("not blocking");
    let mut transport = over(ours);
    transport.transmit(&READ_CLOCK).expect("sent");
    let mut into = [0; 16];
    assert_eq!(
        transport.receive(Some(&mut into), Wait::Not),
        Ok(Received::Later)
    );
    tpm.write_all(&SUCCESS[..4]).expect("part of it");
    assert_eq!(
        transport.receive(Some(&mut into), Wait::Not),
        Ok(Received::Later)
    );
    tpm.write_all(&SUCCESS[4..]).expect("the rest");
    assert_eq!(
        transport.receive(Some(&mut into), Wait::Not),
        Ok(Received::Handed(10))
    );
    assert_eq!(into[..10], SUCCESS, "the first four bytes kept");
}

/// Verifies: REQ-TPM-40. Technique: boundary values -- a receive's timeout
/// at each side of zero and at its ends. Oracle: TCG's TCTI specification,
/// `TSS2_TCTI_TIMEOUT_BLOCK` (-1), and poll(2)'s negative timeout.
#[test]
fn a_negative_timeout_waits_and_any_other_does_not() {
    for timeout in [i32::MIN, -2, -1] {
        assert_eq!(Wait::within(timeout), Wait::Block, "{timeout}");
    }
    for timeout in [0, 1, 50_000, i32::MAX] {
        assert_eq!(Wait::within(timeout), Wait::Not, "{timeout}");
    }
}

/// Verifies: REQ-TPM-40. Technique: error guessing -- a channel that would
/// not wait for the response though the receive may, and a read that timed
/// out: each a fault by its kind, not an answer to ask for again, the
/// channel closed. Oracle: the module's rule; the ESAPI's synchronous
/// calls ask again at once after `TSS2_TCTI_RC_TRY_AGAIN`.
#[test]
fn a_channel_that_would_not_wait_where_asked_to_is_a_fault() {
    let (ours, _tpm) = UnixStream::pair().expect("a socket pair");
    ours.set_nonblocking(true).expect("not blocking");
    let mut transport = over(ours);
    transport.transmit(&READ_CLOCK).expect("sent");
    let Err(Fault::Unread { kind, said }) = transport.receive(None, Wait::Block) else {
        panic!("a fault");
    };
    assert_eq!(
        (kind, said.as_str()),
        (
            ErrorKind::WouldBlock,
            "the channel would not wait, asked to, after 0 of the answer's bytes"
        )
    );
    assert!(transport.descriptor().is_none(), "the channel closed");
    let Err(Fault::Unread { kind, .. }) = read_on(&mut Message::new(), &mut TimingOut) else {
        panic!("a fault");
    };
    assert_eq!(kind, ErrorKind::TimedOut);
}

/// A source whose every read times out.
struct TimingOut;

impl std::io::Read for TimingOut {
    fn read(&mut self, _: &mut [u8]) -> Result<usize, std::io::Error> {
        Err(ErrorKind::TimedOut.into())
    }
}

/// Verifies: REQ-TPM-40. Technique: a worked example -- an emulator's
/// port that takes the connection (the kernel completes it from the
/// listening socket's backlog) and never answers: a receive that may not
/// wait. Oracle: TCG's TCTI specification, `TSS2_TCTI_RC_TRY_AGAIN`; the
/// connection kept for the next receive.
#[cfg(feature = "tpm-emulator")]
#[test]
fn an_emulator_s_answer_not_yet_come_is_asked_again_later() {
    let listening = std::net::TcpListener::bind("127.0.0.1:0").expect("a port of the loopback");
    let port = listening.local_addr().expect("its address").port();
    let mut transport = Transport::opened(&Transmission::Swtpm {
        host: "127.0.0.1".to_owned(),
        port,
    })
    .expect("a transport");
    transport.transmit(&READ_CLOCK).expect("sent");
    let mut into = [0; 16];
    assert_eq!(
        transport.receive(Some(&mut into), Wait::Not),
        Ok(Received::Later)
    );
    assert!(transport.descriptor().is_some(), "the connection kept");
    assert_eq!(transport.answered(), None);
}

/// Verifies: REQ-TPM-40. Technique: partition -- the TPM's end closed
/// before the response, within it, and a size past the most: each a fault
/// by its name, which closes the channel, so that the next command is
/// refused with the same fault and never sent. Oracle: the module's rule.
#[test]
fn a_fault_of_the_answer_is_named_and_closes_the_channel() {
    for (answer, malformed) in [
        (Vec::new(), Malformed::Closed),
        (SUCCESS[..7].to_vec(), Malformed::Partial { after: 7 }),
        (
            declared(5000, 0)[..6].to_vec(),
            Malformed::Longer {
                declared: 5000,
                most: 4096,
            },
        ),
    ] {
        let (mut transport, mut tpm) = paired();
        transport.transmit(&READ_CLOCK).expect("sent");
        tpm.write_all(&answer).expect("answered");
        tpm.shutdown(std::net::Shutdown::Write).expect("ended");
        let fault = Fault::Answer(malformed);
        assert_eq!(transport.receive(None, Wait::Block), Err(fault.clone()));
        assert_eq!(transport.answered(), Some(fault.clone()));
        assert_eq!(transport.answered(), None, "taken once");
        assert!(transport.descriptor().is_none(), "the channel closed");
        assert_eq!(transport.receive(None, Wait::Block), Err(fault.clone()));
        assert_eq!(transport.ready("setLocality"), Err(fault.clone()));
        assert_eq!(transport.transmit(&READ_CLOCK), Err(fault.clone()));
        let mut rest = Vec::new();
        tpm.read_to_end(&mut rest).expect("the channel's end");
        assert_eq!(rest, READ_CLOCK, "nothing sent after the fault");
    }
}

/// Verifies: REQ-TPM-40. Technique: partition -- a command sent to a device
/// whose other end is gone, and one the device took in part. Oracle:
/// write(2), `EPIPE`, and the rule that a device takes a command in one
/// write.
#[test]
fn a_command_the_device_does_not_take_whole_is_named() {
    let (mut transport, tpm) = paired();
    drop(tpm);
    let Err(Fault::Unsent { kind, .. }) = transport.transmit(&READ_CLOCK) else {
        panic!("a command to a device gone");
    };
    assert_eq!(kind, ErrorKind::BrokenPipe);
    assert_eq!(
        super::whole(9, 10),
        Err(Fault::Unsent {
            kind: ErrorKind::WriteZero,
            said: "9 of the command's 10 bytes written".to_owned()
        })
    );
    assert_eq!(super::whole(10, 10), Ok(()));
}

/// Verifies: REQ-TPM-40. Technique: partition -- each call out of the
/// order TCG's TCTI specification gives, a command that is no message, and
/// a call after the finalisation: each refused by name, the channel kept
/// open where the fault was the caller's. Oracle: the TCTI specification's
/// `TSS2_TCTI_RC_BAD_SEQUENCE` and `TSS2_TCTI_RC_BAD_VALUE`.
#[test]
fn a_call_out_of_its_order_is_refused_and_leaves_the_channel_open() {
    let (mut transport, _tpm) = paired();
    assert_eq!(
        transport.receive(None, Wait::Block),
        Err(Fault::Sequence("receive"))
    );
    assert_eq!(transport.ready("setLocality"), Ok(()));
    assert_eq!(
        transport.transmit(&READ_CLOCK[..9]),
        Err(Fault::Command(Malformed::Partial { after: 9 }))
    );
    transport.transmit(&READ_CLOCK).expect("sent");
    assert_eq!(
        transport.transmit(&READ_CLOCK),
        Err(Fault::Sequence("transmit"))
    );
    assert_eq!(
        transport.ready("setLocality"),
        Err(Fault::Sequence("setLocality"))
    );
    assert!(transport.descriptor().is_some(), "still open");
    transport.finalised();
    assert!(transport.descriptor().is_none());
    let finalised = Fault::Sequence("a call after the finalisation");
    assert_eq!(transport.receive(None, Wait::Block), Err(finalised.clone()));
    assert_eq!(transport.ready("setLocality"), Err(finalised.clone()));
    assert_eq!(transport.transmit(&READ_CLOCK), Err(finalised.clone()));
    assert_eq!(
        finalised.to_string(),
        "a call after the finalisation called out of its order"
    );
    transport.panicked();
    assert_eq!(transport.answered(), Some(Fault::Panicked));
}

/// The variable that tells this binary, started again for
/// [`a_child_holds_no_descriptor_named`] alone, which descriptor to look
/// for among its own.
const HELD: &str = "ATOMOS_TSS2_HELD";

/// The test [`HELD`] starts, by its name in this binary.
const CHILD: &str = "transport::tests::a_child_holds_no_descriptor_named";

/// What the descriptor `descriptor` of this process is open on, as
/// `/proc/self/fd` names it: a path, or a socket or pipe by its inode.
fn named(descriptor: BorrowedFd<'_>) -> String {
    std::fs::read_link(format!("/proc/self/fd/{}", descriptor.as_raw_fd()))
        .expect("a descriptor of this process")
        .display()
        .to_string()
}

/// Verifies: REQ-TPM-40, as the half of the tests of [`held_by_a_child`]
/// that runs in the program they start. Technique: a worked example.
/// Oracle: `/proc/self/fd`, whose links name what each descriptor of the
/// process is open on. Passes where none of them is open on what [`HELD`]
/// names; run in a test run of its own, where the variable is not set, it
/// checks nothing -- the tests that start it assert that it ran.
#[test]
fn a_child_holds_no_descriptor_named() {
    let Some(named) = std::env::var_os(HELD) else {
        return;
    };
    let held: Vec<_> = std::fs::read_dir("/proc/self/fd")
        .expect("this process's descriptors")
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .collect();
    assert!(
        held.iter().all(|link| link.as_os_str() != named),
        "the child holds {named:?}"
    );
}

/// Whether a program started while `transport`'s command is under way --
/// this binary again, for [`a_child_holds_no_descriptor_named`] --
/// holds the descriptor the response comes on.
fn held_by_a_child(transport: &Transport) -> bool {
    let descriptor = transport
        .descriptor()
        .expect("a descriptor while a command is under way");
    let ran = atomos_testkit::run::test_output(
        CHILD,
        HELD,
        named(descriptor),
        atomos_testkit::timeout::Timeout::Start,
    )
    .unwrap_or_else(|why| panic!("the test's own process: {}", atomos_error::said(&why)));
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(said.lines().any(|line| line == "running 1 test"), "{said}");
    !ran.status.success()
}

/// The descriptor the response comes on, its `FD_CLOEXEC` taken out --
/// the breaker of the tests below -- or put back.
fn closed_on_exec(transport: &Transport, closed: bool) {
    use atomos_syscall::io::{FdFlags, fcntl_setfd};
    let descriptor = transport.descriptor().expect("a descriptor");
    let flags = if closed {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };
    fcntl_setfd(descriptor, flags).expect("the flag set");
}

/// Verifies: REQ-TPM-40. Technique: a worked example and its breaker -- the
/// device opened by its path, a program started between its command and
/// its response, and the same with the flag taken out. Oracle: the
/// kernel's `/proc/<pid>/fd` of the child: the descriptor closed when the
/// child executed its program, held once the flag is out.
#[test]
fn a_device_is_closed_in_a_program_started_during_a_command() {
    let directory = tempfile::tempdir().expect("a directory");
    let device = directory.path().join("tpmrm0");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        &device,
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("a FIFO in the device's place");
    for breaker in [false, true] {
        let mut transport =
            Transport::opened(&Transmission::Device(device.display().to_string())).expect("opened");
        // The FIFO hands the command back as its answer: a message whole.
        transport.transmit(&READ_CLOCK).expect("sent");
        if breaker {
            closed_on_exec(&transport, false);
        } else {
            let flags = atomos_syscall::io::fcntl_getfd(transport.descriptor().expect("open"));
            assert_eq!(
                flags,
                Ok(atomos_syscall::io::FdFlags::CLOEXEC),
                "from its opening"
            );
        }
        assert_eq!(held_by_a_child(&transport), breaker, "breaker {breaker}");
        if breaker {
            // Put back at once: a program another test starts meanwhile
            // inherits nothing of this one's.
            closed_on_exec(&transport, true);
        }
        let mut answer = [0; 10];
        assert_eq!(
            transport.receive(Some(&mut answer), Wait::Block),
            Ok(Received::Handed(10))
        );
        assert_eq!(answer, READ_CLOCK);
    }
}

/// Verifies: REQ-TPM-40. Technique: as the device's, over the emulator's
/// connection, which is opened inside the command. Oracle: as the
/// device's.
#[cfg(feature = "tpm-emulator")]
#[test]
#[ignore = "an oracle: needs swtpm, and the mechanism stage runs it"]
fn an_emulator_s_connection_is_closed_in_a_program_started_during_a_command() {
    let directory = atomos_testkit::shallow::directory("tss2-held").expect("a directory");
    let emulator = atomos_testkit::tpm::Emulator::started(directory.path());
    let mut transport = Transport::opened(&Transmission::Swtpm {
        host: "127.0.0.1".to_owned(),
        port: emulator.port(),
    })
    .expect("a transport");
    assert!(
        transport.descriptor().is_none(),
        "no connection between commands"
    );
    for breaker in [false, true] {
        transport.transmit(&READ_CLOCK).expect("sent");
        if breaker {
            closed_on_exec(&transport, false);
        } else {
            let flags = atomos_syscall::io::fcntl_getfd(transport.descriptor().expect("open"));
            assert_eq!(
                flags,
                Ok(atomos_syscall::io::FdFlags::CLOEXEC),
                "from its opening"
            );
        }
        assert_eq!(held_by_a_child(&transport), breaker, "breaker {breaker}");
        if breaker {
            // Put back at once: a program another test starts meanwhile
            // inherits nothing of this one's.
            closed_on_exec(&transport, true);
        }
        let mut answer = [0; 64];
        let Ok(Received::Handed(length)) = transport.receive(Some(&mut answer), Wait::Block) else {
            panic!("the clock read");
        };
        assert_eq!(answer[6..10], [0; 4], "TPM_RC_SUCCESS in {length} bytes");
        assert!(transport.descriptor().is_none(), "closed with its answer");
    }
}

/// Verifies: REQ-TPM-40. Technique: partition -- an emulator's port where
/// nothing serves as the transport opens, and one whose emulator went away
/// between the opening and a command. Oracle: connect(2), `ECONNREFUSED`:
/// named by the address, at the opening as a device missing is, and at the
/// command, the channel closed by it.
#[cfg(feature = "tpm-emulator")]
#[test]
fn an_emulator_not_serving_is_named_by_its_address() {
    let refused = |fault: &Fault, address: String| {
        assert!(
            matches!(fault, Fault::Unreached { at, kind: ErrorKind::ConnectionRefused, .. } if *at == address),
            "{}",
            atomos_error::said(fault)
        );
    };
    let (_held, address) = atomos_testkit::listening::refusing();
    let Err(fault) = Transport::opened(&Transmission::Swtpm {
        host: address.ip().to_string(),
        port: address.port(),
    }) else {
        panic!("a transport to no emulator");
    };
    refused(&fault, address.to_string());
    let listening = std::net::TcpListener::bind("127.0.0.1:0").expect("a port of the loopback");
    let address = listening.local_addr().expect("its address");
    let mut transport = Transport::opened(&Transmission::Swtpm {
        host: address.ip().to_string(),
        port: address.port(),
    })
    .expect("a transport, the emulator serving");
    // The address as the fault names it, said before the emulator's socket
    // goes (§5d rule 37).
    let named = address.to_string();
    drop(listening);
    let Err(fault) = transport.transmit(&READ_CLOCK) else {
        panic!("a command to an emulator gone");
    };
    refused(&fault, named);
    assert_eq!(transport.transmit(&READ_CLOCK), Err(fault));
}
