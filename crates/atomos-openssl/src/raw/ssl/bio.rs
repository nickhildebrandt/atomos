// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! The BIO a TLS session reads and writes through: a `BIO_METHOD` whose
//! callbacks call a Rust stream (`Read + Write`), so that OpenSSL's record
//! layer speaks over any stream -- a socket, a socket with deadlines, a
//! recording of a handshake.
//!
//! A callback lets nothing of the stream cross into OpenSSL but a count:
//! an error or a panic of the stream is kept in the BIO's state and OpenSSL
//! is answered -1, and the session takes either back once OpenSSL has
//! returned -- the panic resumed there (OS-8), the error made the session's
//! cause. A count the stream reports beyond the buffer OpenSSL gave is
//! refused the same way, since OpenSSL would read or send bytes past what
//! was moved (OS-6).
//!
//! The BIO says whether its stream ended (`BIO_CTRL_EOF`): OpenSSL asks
//! where a read brought nothing and is not to be retried, and only from
//! the answer tells a stream that ended without the peer's `close_notify`
//! -- a truncation, which RFC 8446 section 6.1 makes every peer announce
//! against -- from one that failed (`SSL_R_UNEXPECTED_EOF_WHILE_READING`,
//! `SSL_get_error(3)`). A BIO that does not answer would leave every end of
//! its stream reading as a failure with no cause.

use core::ffi::{c_char, c_int, c_long, c_void};
use std::any::Any;
use std::io::{self, Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use crate::error::ErrorStack;
use crate::raw::foreign::{ForeignType, foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;
use crate::{cvt, cvt_p, util};

/// What the BIO holds: the stream, and what its last call left for the
/// session to take back.
struct State<S> {
    /// The stream the session reads and writes.
    stream: S,
    /// The error the stream's last failed call returned, until the session
    /// takes it.
    error: Option<io::Error>,
    /// The panic a call of the stream raised, until the session resumes it.
    panic: Option<Box<dyn Any + Send>>,
    /// Whether the stream's last read answered its end: nothing read into
    /// a buffer of at least one byte. What the BIO answers `BIO_CTRL_EOF`.
    ended: bool,
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::BIO_METHOD;
    fn drop = ffi::BIO_meth_free;

    /// The method of a stream's BIO: its read, write, control and destroy
    /// callbacks, for one stream type. A BIO made with it refers to it, so
    /// it outlives the BIO (the session frees the BIO first).
    pub(super) struct BioMethod;
    /// A borrowed [`BioMethod`].
    pub(super) struct BioMethodRef;
}

impl BioMethod {
    /// The method of a BIO over a stream of type `S`.
    fn new<S: Read + Write>() -> Result<BioMethod, ErrorStack> {
        // SAFETY: OS-2, OS-7: OpenSSL is initialised by the context the
        // session was made from; the name is a C string literal, which lives
        // for the program.
        let method = unsafe { ffi::BIO_meth_new(ffi::BIO_TYPE_NONE, c"atomos-stream".as_ptr()) };
        let method = cvt_p(method)?;
        // SAFETY: OS-4: the pointer is not null, and `BIO_meth_new` hands its
        // one reference over.
        let method = unsafe { BioMethod::from_ptr(method) };
        // SAFETY: OS-3, OS-8: `method` is live and ours; `write` is an
        // `extern "C"` function of the type bio.h declares for the slot, and
        // the state it reads is the `State<S>` of this same `S`, which `new`
        // puts in the BIO.
        cvt(unsafe { ffi::BIO_meth_set_write(method.as_ptr(), Some(write::<S>)) })?;
        // SAFETY: OS-3, OS-8: as the write slot's, for `read`.
        cvt(unsafe { ffi::BIO_meth_set_read(method.as_ptr(), Some(read::<S>)) })?;
        // SAFETY: OS-3, OS-8: as the write slot's, for `control`.
        cvt(unsafe { ffi::BIO_meth_set_ctrl(method.as_ptr(), Some(control::<S>)) })?;
        // SAFETY: OS-3, OS-8: as the write slot's, for `destroy`, which takes
        // the state back when the BIO is freed.
        cvt(unsafe { ffi::BIO_meth_set_destroy(method.as_ptr(), Some(destroy::<S>)) })?;
        Ok(method)
    }
}

/// A BIO over `stream`, and the method it refers to, which must outlive it.
/// The caller owns the BIO's one reference (`SSL_set_bio` takes it over).
pub(super) fn new<S: Read + Write>(stream: S) -> Result<(*mut ffi::BIO, BioMethod), ErrorStack> {
    let method = BioMethod::new::<S>()?;
    let state = Box::new(State {
        stream,
        error: None,
        panic: None,
        ended: false,
    });
    // SAFETY: OS-3: `method` is live, and outlives the BIO as the caller
    // keeps it; `BIO_new` allocates the BIO zeroed, its data null and not
    // initialised, and calls no callback of ours.
    let bio = cvt_p(unsafe { ffi::BIO_new(method.as_ptr()) })?;
    // SAFETY: OS-3, OS-5: `bio` is the live BIO just made; the box's one
    // owner becomes the BIO, whose `destroy` frees it.
    unsafe { ffi::BIO_set_data(bio, Box::into_raw(state).cast::<c_void>()) };
    // SAFETY: OS-3: `bio` is that live BIO, marked initialised only now
    // that its data is set, as `BIO_read` and `BIO_write` refuse a BIO that
    // is not.
    unsafe { ffi::BIO_set_init(bio, 1) };
    Ok((bio, method))
}

/// The state of `bio`.
///
/// # Safety
///
/// `bio` is a BIO that [`new`] made for this same `S` and that is still
/// live (its session holds it), and no other reference to its state is
/// used for `'a`.
// SAFETY: OS-3: as the contract above; the data `new` set is a `State<S>`
// until `destroy` takes it.
unsafe fn state<'a, S: 'a>(bio: *mut ffi::BIO) -> &'a mut State<S> {
    // SAFETY: OS-3: the caller's contract: `bio` is live.
    let data = unsafe { ffi::BIO_get_data(bio) }.cast::<State<S>>();
    // SAFETY: OS-3: the caller's contract: the data is the live `State<S>`
    // that `new` put there, borrowed exclusively.
    unsafe { &mut *data }
}

/// Takes the error the stream's last failed call left, if any.
///
/// # Safety
///
/// As [`state`]: `bio` is a live BIO of [`new`] for this `S`.
// SAFETY: OS-3: the caller's contract is `state`'s.
pub(super) unsafe fn take_error<S>(bio: *mut ffi::BIO) -> Option<io::Error> {
    // SAFETY: OS-3: the caller's contract.
    unsafe { state::<S>(bio) }.error.take()
}

/// Takes the panic a call of the stream raised, if any.
///
/// # Safety
///
/// As [`state`]: `bio` is a live BIO of [`new`] for this `S`.
// SAFETY: OS-3: the caller's contract is `state`'s.
pub(super) unsafe fn take_panic<S>(bio: *mut ffi::BIO) -> Option<Box<dyn Any + Send>> {
    // SAFETY: OS-3: the caller's contract.
    unsafe { state::<S>(bio) }.panic.take()
}

/// The stream, borrowed for `'a`.
///
/// # Safety
///
/// `bio` is a live BIO of [`new`] for this `S`, which stays live for `'a`,
/// and its state is not changed for `'a` (the session is borrowed shared).
// SAFETY: OS-3: as the contract above.
pub(super) unsafe fn stream<'a, S: 'a>(bio: *mut ffi::BIO) -> &'a S {
    // SAFETY: OS-3: the caller's contract: `bio` is live for `'a`.
    let data = unsafe { ffi::BIO_get_data(bio) }.cast::<State<S>>();
    // SAFETY: OS-3: the caller's contract: the data is the live `State<S>`
    // of `new`, read shared for `'a`.
    unsafe { &(*data).stream }
}

/// The stream, borrowed mutably for `'a`.
///
/// # Safety
///
/// As [`state`], for `'a`.
// SAFETY: OS-3: the caller's contract is `state`'s.
pub(super) unsafe fn stream_mut<'a, S: 'a>(bio: *mut ffi::BIO) -> &'a mut S {
    // SAFETY: OS-3: the caller's contract.
    &mut unsafe { state::<S>(bio) }.stream
}

/// Whether an error of the stream means "not now": the operation is to be
/// repeated once the stream is ready, rather than given up.
fn retriable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::NotConnected
    )
}

/// What a read or write callback answers OpenSSL for the stream's
/// `outcome`: the count moved, if it is within the `length` OpenSSL gave;
/// else -1, the error or panic kept in `state` and the BIO marked for a
/// retry where the error is one (`mark` is the direction's
/// `BIO_set_retry_*`).
fn answer<S>(
    state: &mut State<S>,
    outcome: Result<Result<usize, io::Error>, Box<dyn Any + Send>>,
    length: usize,
    mark: impl FnOnce(),
) -> c_int {
    match outcome {
        Ok(Ok(count)) if count <= length => c_int::try_from(count).unwrap_or(-1),
        Ok(Ok(count)) => {
            state.error = Some(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the stream reported {count} bytes moved for a buffer of {length}"),
            ));
            -1
        }
        Ok(Err(error)) => {
            if retriable(&error) {
                mark();
            }
            state.error = Some(error);
            -1
        }
        Err(panic) => {
            state.panic = Some(panic);
            -1
        }
    }
}

/// The BIO's write: the stream's `write` of the `length` bytes at `bytes`.
///
/// # Safety
///
/// OpenSSL calls it, through `BIO_write`, with `bio` a live BIO of [`new`]
/// for this `S` and `bytes` readable for `length` bytes.
// SAFETY: OS-8: the function bio.h declares for a method's write; the caller
// is OpenSSL, under the contract above.
unsafe extern "C" fn write<S: Write>(
    bio: *mut ffi::BIO,
    bytes: *const c_char,
    length: c_int,
) -> c_int {
    // `BIO_write` refuses a negative length before it calls the method; an
    // empty buffer stands for one all the same.
    let length = usize::try_from(length).unwrap_or(0);
    // SAFETY: OS-3: `bio` is live and ours, its retry flags OpenSSL's to
    // clear.
    unsafe { ffi::BIO_clear_retry_flags(bio) };
    // SAFETY: OS-3: `bio` is a live BIO of `new` for this `S`, its state
    // borrowed for this call only.
    let state = unsafe { state::<S>(bio) };
    // SAFETY: OS-6: `bytes` holds `length` bytes, read for this call only.
    let bytes = unsafe { util::from_raw_parts(bytes.cast::<u8>(), length) };
    let outcome = catch_unwind(AssertUnwindSafe(|| state.stream.write(bytes)));
    // SAFETY: OS-3: `bio` is live for the call.
    answer(state, outcome, length, || unsafe {
        ffi::BIO_set_retry_write(bio);
    })
}

/// The BIO's read: the stream's `read` into the `length` bytes at `bytes`.
///
/// # Safety
///
/// OpenSSL calls it, through `BIO_read`, with `bio` a live BIO of [`new`]
/// for this `S` and `bytes` writable for `length` bytes.
// SAFETY: OS-8: the function bio.h declares for a method's read; the caller
// is OpenSSL, under the contract above.
unsafe extern "C" fn read<S: Read>(bio: *mut ffi::BIO, bytes: *mut c_char, length: c_int) -> c_int {
    // As in `write`: `BIO_read` refuses a negative length.
    let length = usize::try_from(length).unwrap_or(0);
    // SAFETY: OS-3: `bio` is live and ours, its retry flags OpenSSL's to
    // clear.
    unsafe { ffi::BIO_clear_retry_flags(bio) };
    // SAFETY: OS-3: `bio` is a live BIO of `new` for this `S`, its state
    // borrowed for this call only.
    let state = unsafe { state::<S>(bio) };
    // SAFETY: OS-6: `bytes` holds `length` bytes, zeroed before the stream
    // sees them (they may be uninitialised) and written for this call only.
    let bytes = unsafe { util::zeroed_slice_from_raw_parts_mut(bytes.cast::<u8>(), length) };
    let outcome = catch_unwind(AssertUnwindSafe(|| state.stream.read(bytes)));
    state.ended = length > 0 && matches!(outcome, Ok(Ok(0)));
    // SAFETY: OS-3: `bio` is live for the call.
    answer(state, outcome, length, || unsafe {
        ffi::BIO_set_retry_read(bio);
    })
}

/// The BIO's control: a flush (`BIO_CTRL_FLUSH`) is the stream's `flush`,
/// answered 1 for done and 0 for failed; the question of the end
/// (`BIO_CTRL_EOF`) is answered 1 where the stream's last read answered
/// its end, else 0; every other command is answered 0, "not supported", as
/// a BIO without it would be.
///
/// # Safety
///
/// OpenSSL calls it, through `BIO_ctrl`, with `bio` a live BIO of [`new`]
/// for this `S`.
// SAFETY: OS-8: the function bio.h declares for a method's control; the
// caller is OpenSSL, under the contract above.
unsafe extern "C" fn control<S: Write>(
    bio: *mut ffi::BIO,
    command: c_int,
    _number: c_long,
    _pointer: *mut c_void,
) -> c_long {
    // SAFETY: OS-3: `bio` is live and ours.
    let state = unsafe { state::<S>(bio) };
    match command {
        ffi::BIO_CTRL_EOF => c_long::from(state.ended),
        ffi::BIO_CTRL_FLUSH => flushed(state),
        _ => 0,
    }
}

/// The stream's `flush`, as the control answers it: 1 for done, 0 for
/// failed, the error or panic kept in `state`.
fn flushed<S: Write>(state: &mut State<S>) -> c_long {
    match catch_unwind(AssertUnwindSafe(|| state.stream.flush())) {
        Ok(Ok(())) => 1,
        Ok(Err(error)) => {
            state.error = Some(error);
            0
        }
        Err(panic) => {
            state.panic = Some(panic);
            0
        }
    }
}

/// The BIO's destroy: frees the state [`new`] put in it, the stream with
/// it, when OpenSSL frees the BIO.
///
/// # Safety
///
/// OpenSSL calls it, through `BIO_free`, once, with `bio` a BIO of this
/// method whose data is the `State<S>` that [`new`] set.
// SAFETY: OS-5, OS-8: the function bio.h declares for a method's destroy;
// OpenSSL calls it once per BIO, so the state is freed once.
unsafe extern "C" fn destroy<S>(bio: *mut ffi::BIO) -> c_int {
    // SAFETY: OS-3: `bio` is the BIO being freed, still live for the call.
    let data = unsafe { ffi::BIO_get_data(bio) };
    // SAFETY: OS-5: the data is the box `new` gave up to the BIO -- never
    // null, as `new` sets it right after `BIO_new` succeeded and before
    // anything can free the BIO (a failed `BIO_new` frees its BIO without
    // calling the method) -- taken back once, here, and the BIO no longer
    // points at it after.
    drop(unsafe { Box::from_raw(data.cast::<State<S>>()) });
    // SAFETY: OS-3: as above; the BIO points at no state from here.
    unsafe { ffi::BIO_set_data(bio, ptr::null_mut()) };
    // SAFETY: OS-3: as above; the BIO is no longer initialised.
    unsafe { ffi::BIO_set_init(bio, 0) };
    1
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::{State, answer, retriable};

    /// A state over nothing, as a callback finds it.
    fn fresh() -> State<()> {
        State {
            stream: (),
            error: None,
            panic: None,
            ended: false,
        }
    }

    /// Verifies: OS-8. Technique: partition. Oracle: specification.
    #[test]
    fn would_block_and_not_connected_are_retried_and_others_given_up() {
        assert!(retriable(&io::Error::from(io::ErrorKind::WouldBlock)));
        assert!(retriable(&io::Error::from(io::ErrorKind::NotConnected)));
        assert!(!retriable(&io::Error::from(io::ErrorKind::BrokenPipe)));
        assert!(!retriable(&io::Error::from(io::ErrorKind::UnexpectedEof)));
    }

    /// Verifies: OS-6. Technique: boundary. Oracle: specification.
    #[test]
    fn a_count_within_the_buffer_is_answered_as_it_is() {
        let mut state = fresh();
        let mut marked = false;
        assert_eq!(answer(&mut state, Ok(Ok(5)), 5, || marked = true), 5);
        assert_eq!(answer(&mut state, Ok(Ok(0)), 5, || marked = true), 0);
        assert!(!marked, "no retry for a count");
        assert!(state.error.is_none() && state.panic.is_none());
    }

    /// Verifies: OS-6. Technique: boundary. Oracle: specification.
    #[test]
    fn a_count_beyond_the_buffer_is_refused_and_kept_as_invalid_data() {
        let mut state = fresh();
        assert_eq!(answer(&mut state, Ok(Ok(6)), 5, || {}), -1);
        let error = state.error.expect("the refused count kept as an error");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            "the stream reported 6 bytes moved for a buffer of 5"
        );
    }

    /// Verifies: OS-8. Technique: partition, fault-injection. Oracle: specification.
    #[test]
    fn a_retriable_error_marks_the_bio_and_another_does_not() {
        let mut state = fresh();
        let mut marked = false;
        let blocked = Err(io::Error::from(io::ErrorKind::WouldBlock));
        assert_eq!(answer(&mut state, Ok(blocked), 5, || marked = true), -1);
        assert!(marked, "would block asks OpenSSL to retry");
        assert_eq!(
            state.error.take().map(|error| error.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        let mut marked = false;
        let broken = Err(io::Error::from(io::ErrorKind::BrokenPipe));
        assert_eq!(answer(&mut state, Ok(broken), 5, || marked = true), -1);
        assert!(!marked, "a broken pipe is given up");
        assert_eq!(
            state.error.map(|error| error.kind()),
            Some(io::ErrorKind::BrokenPipe)
        );
    }

    /// Verifies: OS-8, REQ-CRYPTO-276. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_panic_is_kept_for_the_session_and_answered_as_a_failure() {
        let mut state = fresh();
        let panic: Box<dyn std::any::Any + Send> = Box::new("blammo");
        assert_eq!(answer(&mut state, Err(panic), 5, || {}), -1);
        let kept = state.panic.expect("the panic kept");
        assert_eq!(kept.downcast_ref::<&str>(), Some(&"blammo"));
        assert!(state.error.is_none());
    }
}
