// SPDX-License-Identifier: Apache-2.0

//! The transmission interface's tests, through the callbacks the ESAPI
//! calls: each step of `receive`'s contract, each pointer refused, each
//! fault's code, a panic contained and resumed, and the ESAPI's own calls
//! over a device or a TPM a test plays -- a module of their own, as the
//! callbacks' file would pass its length with them.

use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

use super::{
    Interface, answer, called, cancel, code, finalize, get_poll_handles, receive, set_locality,
    transmit,
};
use crate::raw::ffi;
use crate::transport::{Fault, Malformed, Transport};
use crate::{Error, Transmission};

/// `TPM2_ReadClock`: `TPM_ST_NO_SESSIONS`, ten bytes, `TPM_CC_ReadClock`.
const READ_CLOCK: [u8; 10] = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x81];

/// A response of ten bytes: `TPM_ST_NO_SESSIONS`, `TPM_RC_SUCCESS`.
const SUCCESS: [u8; 10] = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0];

/// A FIFO in a directory of its own, standing where a device would: what
/// is written to it is what is read from it, so that a command sent comes
/// back as its own answer, a message whole.
fn fifo() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("tpmrm0");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        &path,
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("a FIFO");
    (directory, path)
}

/// The transmission interface over the FIFO at `path`.
fn interface(path: &std::path::Path) -> Interface {
    Interface::new(
        Transport::opened(&Transmission::Device(path.display().to_string())).expect("opened"),
    )
}

/// The FIFO at `path` opened beside the interface, to read and write what
/// the TPM would.
fn beside(path: &std::path::Path) -> std::fs::File {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("the FIFO opened beside")
}

/// `transmit` of `command`, through the interface's pointer.
fn transmitted(interface: &Interface, command: &[u8]) -> ffi::TSS2_RC {
    // SAFETY: TS-8: the interface's own context, and a command's bytes
    // borrowed for the call.
    unsafe { transmit(interface.as_ptr(), command.len(), command.as_ptr()) }
}

/// `receive` into `into` -- none, to ask the size -- within `timeout`
/// milliseconds: its code and the size it wrote.
fn received(interface: &Interface, into: Option<&mut [u8]>, timeout: i32) -> (ffi::TSS2_RC, usize) {
    let mut size = into.as_ref().map_or(0, |into| into.len());
    let response = into.map_or(core::ptr::null_mut(), <[u8]>::as_mut_ptr);
    // SAFETY: TS-8: the interface's own context, a local's address for the
    // size, and a buffer of `size` bytes or null.
    let answered = unsafe { receive(interface.as_ptr(), &raw mut size, response, timeout) };
    (answered, size)
}

/// Verifies: TS-8, REQ-TPM-40. Technique: a worked example of each step of
/// `receive`'s contract in TCG's TCTI specification that waits, through
/// the function the ESAPI calls: a command sent, its response's size
/// asked, a buffer too short, one long enough. Oracle: the specification's
/// `TSS2_TCTI_RC_INSUFFICIENT_BUFFER`, the response kept until handed.
#[test]
fn a_response_is_handed_as_the_tcti_specification_says() {
    let (_directory, path) = fifo();
    let interface = interface(&path);
    assert_eq!(transmitted(&interface, &READ_CLOCK), ffi::TSS2_RC_SUCCESS);
    assert_eq!(received(&interface, None, -1), (ffi::TSS2_RC_SUCCESS, 10));
    let mut short = [0; 9];
    assert_eq!(
        received(&interface, Some(&mut short), -1),
        (code(ffi::TSS2_BASE_RC_INSUFFICIENT_BUFFER), 10)
    );
    let mut long = [0; 32];
    assert_eq!(
        received(&interface, Some(&mut long), -1),
        (ffi::TSS2_RC_SUCCESS, 10)
    );
    assert_eq!(long[..10], READ_CLOCK, "the FIFO's echo");
    assert_eq!(interface.answered(), None);
}

/// Verifies: TS-8, REQ-TPM-40. Technique: a worked example through the
/// function the ESAPI calls, over a descriptor that answers at once (one
/// end of a socket pair, not blocking): a receive that may not wait finds
/// nothing, one with a timeout of 50 seconds too, at once -- taken as one
/// that waits, it would be a fault, the channel not waiting where asked
/// to --; then the response. Oracle: the TCTI specification's
/// `TSS2_TCTI_RC_TRY_AGAIN`, and the transport's rule that a timeout other
/// than `TSS2_TCTI_TIMEOUT_BLOCK` does not wait.
#[test]
fn a_receive_that_may_not_wait_is_asked_again() {
    let (ours, mut tpm) = UnixStream::pair().expect("a socket pair");
    ours.set_nonblocking(true).expect("not blocking");
    let interface = Interface::new(Transport::over(std::fs::File::from(OwnedFd::from(ours))));
    assert_eq!(transmitted(&interface, &READ_CLOCK), ffi::TSS2_RC_SUCCESS);
    let mut taken = [0; 10];
    std::io::Read::read_exact(&mut tpm, &mut taken).expect("the command taken off");
    assert_eq!(taken, READ_CLOCK);
    let mut long = [0; 32];
    for timeout in [0, 50_000] {
        assert_eq!(
            received(&interface, Some(&mut long), timeout).0,
            code(ffi::TSS2_BASE_RC_TRY_AGAIN),
            "within {timeout} milliseconds"
        );
    }
    tpm.write_all(&SUCCESS).expect("answered");
    assert_eq!(
        received(&interface, Some(&mut long), 0),
        (ffi::TSS2_RC_SUCCESS, 10)
    );
    assert_eq!(long[..10], SUCCESS);
    assert_eq!(interface.answered(), None);
}

/// Verifies: TS-8. Technique: partition -- each pointer the specification
/// lets be null and each it does not, a context of another interface's,
/// and each fault's code. Oracle: the TCTI specification's codes:
/// `BAD_REFERENCE` for a null that may not be, `BAD_CONTEXT` for another's
/// context, and one code for each kind of fault.
#[test]
fn a_callback_refuses_what_is_not_its_own_and_answers_each_fault_s_code() {
    let (_directory, path) = fifo();
    let interface = interface(&path);
    let null = core::ptr::null_mut();
    // SAFETY: TS-8: a null context, which the callback refuses unread.
    let refused = unsafe { transmit(null, READ_CLOCK.len(), READ_CLOCK.as_ptr()) };
    assert_eq!(refused, code(ffi::TSS2_BASE_RC_BAD_REFERENCE));
    // SAFETY: TS-8: the interface's own context and a null command.
    let refused = unsafe { transmit(interface.as_ptr(), 10, core::ptr::null()) };
    assert_eq!(refused, code(ffi::TSS2_BASE_RC_BAD_REFERENCE));
    // SAFETY: TS-8: the interface's own context and a null size.
    let refused = unsafe { receive(interface.as_ptr(), null.cast(), null.cast(), -1) };
    assert_eq!(refused, code(ffi::TSS2_BASE_RC_BAD_REFERENCE));
    // SAFETY: TS-8: as above, the poll handles' count null.
    let refused = unsafe { get_poll_handles(interface.as_ptr(), null.cast(), null.cast()) };
    assert_eq!(refused, code(ffi::TSS2_BASE_RC_BAD_REFERENCE));
    let mut foreign = ffi::TSS2_TCTI_CONTEXT_COMMON_V2 {
        v1: ffi::TSS2_TCTI_CONTEXT_COMMON_V1 {
            magic: 0xf05b_04cd_9f02_728a,
            version: 2,
            transmit: None,
            receive: None,
            finalize: None,
            cancel: None,
            getPollHandles: None,
            setLocality: None,
        },
        makeSticky: None,
    };
    // SAFETY: TS-8: a context whose magic is tpm2-tss's device interface's,
    // which the callback reads that far and refuses.
    let refused = unsafe { cancel((&raw mut foreign).cast()) };
    assert_eq!(refused, code(ffi::TSS2_BASE_RC_BAD_CONTEXT));
    for (fault, base) in [
        (
            Fault::Unreached {
                at: "/dev/tpmrm0".to_owned(),
                kind: std::io::ErrorKind::NotFound,
                said: String::new(),
            },
            ffi::TSS2_BASE_RC_NO_CONNECTION,
        ),
        (
            Fault::Unsent {
                kind: std::io::ErrorKind::BrokenPipe,
                said: String::new(),
            },
            ffi::TSS2_BASE_RC_IO_ERROR,
        ),
        (
            Fault::Unread {
                kind: std::io::ErrorKind::BrokenPipe,
                said: String::new(),
            },
            ffi::TSS2_BASE_RC_IO_ERROR,
        ),
        (
            Fault::Command(Malformed::Closed),
            ffi::TSS2_BASE_RC_BAD_VALUE,
        ),
        (
            Fault::Answer(Malformed::Closed),
            ffi::TSS2_BASE_RC_MALFORMED_RESPONSE,
        ),
        (Fault::Sequence("receive"), ffi::TSS2_BASE_RC_BAD_SEQUENCE),
        (Fault::Panicked, ffi::TSS2_BASE_RC_GENERAL_FAILURE),
    ] {
        assert_eq!(answer(&fault), 0x000a_0000 | base, "{fault:?}");
    }
}

/// Verifies: TS-8. Technique: partition -- the descriptor asked for its
/// count, into no room, and into room for it; locality 0 between commands
/// and during one, another locality; a cancel; a call after `finalize`.
/// Oracle: the TCTI specification's `getPollHandles`, `setLocality`,
/// `cancel` and `finalize`, and poll(2)'s `POLLIN`.
#[test]
fn the_other_callbacks_answer_what_this_interface_offers() {
    let (_directory, path) = fifo();
    let interface = interface(&path);
    let mut count = 0;
    let asked =
        // SAFETY: TS-8: the interface's own context, no array, a local count.
        unsafe { get_poll_handles(interface.as_ptr(), core::ptr::null_mut(), &raw mut count) };
    assert_eq!((asked, count), (ffi::TSS2_RC_SUCCESS, 1));
    let mut handle = ffi::TSS2_TCTI_POLL_HANDLE {
        fd: -1,
        events: 0,
        revents: 0,
    };
    let mut room = 0;
    // SAFETY: TS-8: an array of one handle, said to hold none.
    let asked = unsafe { get_poll_handles(interface.as_ptr(), &raw mut handle, &raw mut room) };
    assert_eq!(
        (asked, room),
        (code(ffi::TSS2_BASE_RC_INSUFFICIENT_BUFFER), 1)
    );
    // SAFETY: TS-8: an array of one handle, said to hold one.
    let asked = unsafe { get_poll_handles(interface.as_ptr(), &raw mut handle, &raw mut room) };
    assert_eq!(asked, ffi::TSS2_RC_SUCCESS);
    assert_eq!(
        std::fs::read_link(format!("/proc/self/fd/{}", handle.fd)).ok(),
        std::fs::canonicalize(&path).ok(),
        "the descriptor is the device's"
    );
    assert_eq!(
        handle.events,
        atomos_syscall::event::PollFlags::IN.bits().cast_signed()
    );
    // SAFETY: TS-8: the interface's own context, as in the rest.
    let locality = |locality| unsafe { set_locality(interface.as_ptr(), locality) };
    assert_eq!(locality(0), ffi::TSS2_RC_SUCCESS);
    assert_eq!(locality(3), code(ffi::TSS2_BASE_RC_NOT_IMPLEMENTED));
    assert_eq!(transmitted(&interface, &READ_CLOCK), ffi::TSS2_RC_SUCCESS);
    assert_eq!(locality(0), code(ffi::TSS2_BASE_RC_BAD_SEQUENCE));
    // SAFETY: TS-8: as above.
    let cancelled = unsafe { cancel(interface.as_ptr()) };
    assert_eq!(cancelled, code(ffi::TSS2_BASE_RC_NOT_IMPLEMENTED));
    assert_eq!(interface.answered(), Some(Fault::Sequence("setLocality")));
    // SAFETY: TS-8: as above.
    unsafe { finalize(interface.as_ptr()) };
    let mut none = 7;
    let asked =
        // SAFETY: TS-8: as above, no array.
        unsafe { get_poll_handles(interface.as_ptr(), core::ptr::null_mut(), &raw mut none) };
    assert_eq!(
        (asked, none),
        (ffi::TSS2_RC_SUCCESS, 0),
        "no descriptor left"
    );
    assert_eq!(
        transmitted(&interface, &READ_CLOCK),
        code(ffi::TSS2_BASE_RC_BAD_SEQUENCE)
    );
    assert_eq!(locality(0), code(ffi::TSS2_BASE_RC_BAD_SEQUENCE));
}

/// Verifies: TS-8. Technique: error guessing -- a callback's body that
/// panics. Oracle: decision 0422 section 5.1: the library is answered a
/// general failure, and the panic resumes on the caller's thread once the
/// call returns, where the context asks the interface.
#[test]
fn a_callback_s_panic_is_answered_as_a_failure_and_resumed_after() {
    let (_directory, path) = fifo();
    let interface = interface(&path);
    // SAFETY: TS-8: the interface's own context.
    let answered = unsafe { called(interface.as_ptr(), |_| panic!("a callback's own panic")) };
    assert_eq!(answered, code(ffi::TSS2_BASE_RC_GENERAL_FAILURE));
    let resumed = catch_unwind(AssertUnwindSafe(|| interface.answered())).expect_err("resumed");
    assert_eq!(
        resumed.downcast_ref::<&str>(),
        Some(&"a callback's own panic")
    );
    assert_eq!(
        interface.answered(),
        None,
        "its fault taken with the panic, not left for a later call"
    );
}

/// Verifies: TS-2, TS-8, REQ-TPM-40. Technique: a worked example through the
/// ESAPI: a device whose answer says a size past the most a response may
/// be. Oracle: the module's rule -- the ESAPI's failure of the
/// transmission interface's layer is named by the fault the transport met,
/// by the call that met it.
#[test]
fn a_fault_the_esapi_meets_is_named_by_its_call_and_the_transport_s_words() {
    let (_directory, path) = fifo();
    let context = super::super::Context::open(&Transmission::Device(path.display().to_string()))
        .unwrap_or_else(|why| panic!("a context: {}", atomos_error::said(&why)));
    let mut tpm = beside(&path);
    // Laid in the FIFO before the command, so read first as its answer.
    tpm.write_all(&[0x80, 0x01, 0, 0, 0x13, 0x88])
        .expect("an answer of 5000 bytes, said");
    let Err(Error::Transport { call, fault }) = context.read_clock() else {
        panic!("a malformed answer");
    };
    assert_eq!(call, "Esys_ReadClock");
    assert_eq!(
        fault,
        Fault::Answer(Malformed::Longer {
            declared: 5000,
            most: 4096
        })
    );
    // The channel closed: the next command is refused, whether by the
    // transport or by the ESAPI, whose context the failure left in error.
    assert!(context.read_clock().is_err(), "nothing answered after it");
}

/// Verifies: TS-2, TS-3. Technique: a worked example over a TPM the test
/// plays on the other end of a socket pair, which answers every command
/// with one NV index's public area: the index's object made by
/// `Esys_TR_FromTPMPublic` and its handle closed by the object's drop,
/// twice, then the context dropped before its interface, which closes the
/// channel. Oracle: TPM 2.0 Part 3, `TPM2_NV_ReadPublic`, and Part 1's
/// Name of an NV index; the ESAPI's `Esys_TR_Close`, which sends nothing --
/// so the TPM is asked `TPM2_NV_ReadPublic` once for each object, and
/// nothing else.
#[test]
fn an_index_s_handle_is_read_once_and_closed_by_its_drop() {
    use atomos_cryptography::digest::{Standard, standard};
    /// `TPM_CC_NV_ReadPublic`.
    const NV_READ_PUBLIC: u32 = 0x0169;
    let area = crate::NvPublic {
        index: 0x0150_0001,
        name_algorithm: 0x000b,
        attributes: (1 << 1) | (1 << 17),
        policy: Vec::new(),
        size: 8,
    }
    .marshal()
    .expect("an NV index's public area");
    let name = [[0x00, 0x0b].as_slice(), &standard(Standard::TpmName, &area)].concat();
    let sized = |bytes: &[u8]| {
        let size = u16::try_from(bytes.len()).expect("a size of two bytes");
        [size.to_be_bytes().as_slice(), bytes].concat()
    };
    let parameters = [sized(&area), sized(&name)].concat();
    let length = u32::try_from(10 + parameters.len()).expect("a length");
    let answer = [
        [0x80, 0x01].as_slice(),
        &length.to_be_bytes(),
        &[0; 4],
        &parameters,
    ]
    .concat();
    let (ours, mut theirs) = UnixStream::pair().expect("a socket pair");
    let tpm = std::thread::spawn(move || {
        let mut asked = Vec::new();
        while let Ok(command) = crate::transport::read(&mut theirs) {
            let code = command
                .get(6..10)
                .and_then(|code| <[u8; 4]>::try_from(code).ok());
            asked.push(code.map(u32::from_be_bytes));
            theirs.write_all(&answer).expect("answered");
        }
        asked
    });
    let context =
        super::super::Context::over(Transport::over(std::fs::File::from(OwnedFd::from(ours))))
            .unwrap_or_else(|why| panic!("a context: {}", atomos_error::said(&why)));
    for round in 0..2 {
        let index = context
            .tr_from_tpm_public(0x0150_0001)
            .unwrap_or_else(|why| panic!("round {round}: {}", atomos_error::said(&why)));
        drop(index);
    }
    drop(context);
    let asked = tpm.join().expect("the TPM's thread");
    assert_eq!(
        asked,
        [Some(NV_READ_PUBLIC); 2],
        "one command for each object"
    );
}
