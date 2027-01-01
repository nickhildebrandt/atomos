// SPDX-License-Identifier: Apache-2.0

//! The transmission interface's C face: the context the ESAPI is handed,
//! laid out as tpm2-tss's `TSS2_TCTI_CONTEXT_COMMON_V2` begins it
//! (`<tss2/tss2_tcti.h>`, TCG's TSS 2.0 TCTI specification), and its
//! callbacks, each of which hands [`Transport`] the call in Rust's terms and
//! answers what it answered in the TCTI's response codes.
//!
//! The callbacks: `transmit` and `receive` -- the command, its response;
//! `finalize`, which closes the channel; `getPollHandles`, the descriptor the
//! response comes on; `setLocality`, locality 0 alone, which is the one the
//! kernel's resource manager speaks at and the emulator starts in; and
//! `cancel`, which neither the resource manager nor this interface offers
//! (`TSS2_TCTI_RC_NOT_IMPLEMENTED`, as tpm2-tss's own device interface
//! answers). `makeSticky`, the version 2 member only a resource manager's
//! interface implements, is none, which tpm2-tss's header reads as not
//! implemented.

use core::ptr::NonNull;
use std::os::fd::AsRawFd as _;

use atomos_foreign::{Caught, contain};

use super::ffi;
use crate::transport::{Fault, Received, Transport, Wait};

/// This interface's own magic number, which each callback finds first in
/// the context it is handed (TCG's TCTI specification: every interface
/// checks its own): `atomosTP` in ASCII.
const MAGIC: u64 = u64::from_be_bytes(*b"atomosTP");

// The magic stands first in the common part, where a callback reads it of
// a context it does not yet know to be this interface's.
const _: () = assert!(core::mem::offset_of!(ffi::TSS2_TCTI_CONTEXT_COMMON_V1, magic) == 0);

/// The version of the common part laid out: 2, the one that ends with
/// `makeSticky`.
const VERSION: u32 = 2;

/// A transmission interface's context: the common part first, where the
/// ESAPI reads the version and the callbacks (TS-8), then what the
/// callbacks reach.
#[repr(C)]
struct Tcti {
    /// What tpm2-tss's header lays out.
    common: ffi::TSS2_TCTI_CONTEXT_COMMON_V2,
    /// A callback's panic, resumed once the ESAPI's call has returned.
    caught: Caught,
    /// The state and the channel.
    transport: Transport,
}

/// A transmission interface handed to the ESAPI, owned here and freed once,
/// when the owner is dropped (TS-8).
pub(super) struct Interface {
    /// The context, a box's, the ESAPI's to call back with.
    tcti: NonNull<Tcti>,
}

impl Interface {
    /// The interface over `transport`.
    pub(super) fn new(transport: Transport) -> Self {
        let tcti = Box::new(Tcti {
            common: ffi::TSS2_TCTI_CONTEXT_COMMON_V2 {
                v1: ffi::TSS2_TCTI_CONTEXT_COMMON_V1 {
                    magic: MAGIC,
                    version: VERSION,
                    transmit: Some(transmit),
                    receive: Some(receive),
                    finalize: Some(finalize),
                    cancel: Some(cancel),
                    getPollHandles: Some(get_poll_handles),
                    setLocality: Some(set_locality),
                },
                makeSticky: None,
            },
            caught: Caught::new(),
            transport,
        });
        Self {
            tcti: NonNull::from(Box::leak(tcti)),
        }
    }

    /// The context, for the ESAPI.
    pub(super) fn as_ptr(&self) -> *mut ffi::TSS2_TCTI_CONTEXT {
        self.tcti.as_ptr().cast()
    }

    /// The fault the transport answered since the last call, taken: the
    /// cause of a call the ESAPI failed with a code of the TCTI's layer.
    /// A callback's panic is resumed then, on this thread, its fault taken
    /// with it, so that no later call is named by it -- unless the thread
    /// is already panicking, as where an object's release in its drop asks
    /// during an unwinding (CONTRIBUTING §3 rule 7): a second panic then
    /// would abort the process.
    pub(super) fn answered(&self) -> Option<Fault> {
        // SAFETY: TS-8: the box the owner holds, live until its drop; the
        // ESAPI calls back only within a call of this thread's, which has
        // returned, and the owner reaches it nowhere else: this is the one
        // reference to it while it lives.
        let tcti = unsafe { &mut *self.tcti.as_ptr() };
        let fault = tcti.transport.answered();
        if !std::thread::panicking() {
            tcti.caught.resume();
        }
        fault
    }
}

impl Drop for Interface {
    fn drop(&mut self) {
        // SAFETY: TS-8: the pointer is the box `new` leaked, taken back
        // once; the ESAPI's context that called back with it was finalised
        // before (the field order of `Context`).
        drop(unsafe { Box::from_raw(self.tcti.as_ptr()) });
    }
}

/// The TCTI's response code of `base`, one of `tss2_common.h`'s base codes.
fn code(base: u32) -> ffi::TSS2_RC {
    ffi::TSS2_TCTI_RC_LAYER | base
}

/// The response code a fault is answered with.
fn answer(fault: &Fault) -> ffi::TSS2_RC {
    code(match fault {
        Fault::Unreached { .. } => ffi::TSS2_BASE_RC_NO_CONNECTION,
        Fault::Unsent { .. } | Fault::Unread { .. } => ffi::TSS2_BASE_RC_IO_ERROR,
        Fault::Command(_) => ffi::TSS2_BASE_RC_BAD_VALUE,
        Fault::Answer(_) => ffi::TSS2_BASE_RC_MALFORMED_RESPONSE,
        Fault::Sequence(_) => ffi::TSS2_BASE_RC_BAD_SEQUENCE,
        Fault::Panicked => ffi::TSS2_BASE_RC_GENERAL_FAILURE,
    })
}

/// What `body` answers of the transport in `context`, contained: a null or
/// foreign context is refused before it is read as this interface's -- of
/// a foreign one the magic alone is read, through the common part every
/// interface's context begins with --, and a panic is kept for the caller
/// and answered as a general failure.
///
/// # Safety
///
/// TS-8: `context` is null, or a live transmission interface's context,
/// which begins with `<tss2/tss2_tcti.h>`'s common part; where its magic is
/// this interface's, it is the pointer [`Interface::new`] made, reached by
/// no other reference while the callback runs. Were it a context of less
/// than the common part, the magic's read would be out of its bounds.
// SAFETY: TS-8: its `# Safety` says what the caller holds.
unsafe fn called(
    context: *mut ffi::TSS2_TCTI_CONTEXT,
    body: impl FnOnce(&mut Transport) -> ffi::TSS2_RC,
) -> ffi::TSS2_RC {
    let Some(context) = NonNull::new(context) else {
        return code(ffi::TSS2_BASE_RC_BAD_REFERENCE);
    };
    // SAFETY: TS-8: the caller's contract -- a live context, whichever
    // interface's, begins with the common part, whose first member, at its
    // start (asserted beside `MAGIC`), is the magic, a `u64` aligned as the
    // part is. It is read by value through the pointer: no reference is
    // made to what may be another interface's.
    let magic = unsafe { context.cast::<u64>().read() };
    if magic != MAGIC {
        return code(ffi::TSS2_BASE_RC_BAD_CONTEXT);
    }
    // SAFETY: TS-8: the magic is this interface's: the context is the box
    // `Interface::new` made, live, reached by no other reference.
    let tcti = unsafe { &mut *context.cast::<Tcti>().as_ptr() };
    let Tcti {
        caught, transport, ..
    } = tcti;
    let answered = contain(caught, None, || Some(body(transport)));
    answered.unwrap_or_else(|| {
        transport.panicked();
        answer(&Fault::Panicked)
    })
}

/// `transmit`: the command's `size` bytes at `command` sent.
// SAFETY: TS-8: called by the ESAPI with its context (`called`'s
// contract) and `command` its `size` bytes, read during the call.
unsafe extern "C" fn transmit(
    context: *mut ffi::TSS2_TCTI_CONTEXT,
    size: usize,
    command: *const u8,
) -> ffi::TSS2_RC {
    let body = |transport: &mut Transport| {
        if command.is_null() {
            return code(ffi::TSS2_BASE_RC_BAD_REFERENCE);
        }
        // SAFETY: TS-8: the ESAPI's buffer of `size` bytes, not null,
        // unchanged while the call reads it.
        let command = unsafe { core::slice::from_raw_parts(command, size) };
        transport
            .transmit(command)
            .map_or_else(|fault| answer(&fault), |()| ffi::TSS2_RC_SUCCESS)
    };
    // SAFETY: TS-8: the function's contract.
    unsafe { called(context, body) }
}

/// `receive`: the response into the `*size` bytes at `response`, its size
/// written to `size` -- or, where `response` is null, its size alone --,
/// waited for as long as it takes where `timeout` is negative
/// (`TSS2_TCTI_TIMEOUT_BLOCK`, the ESAPI's synchronous calls' one), else
/// not at all ([`Wait`]).
// SAFETY: TS-8: called by the ESAPI with its context (`called`'s
// contract), `size` its place for the size, and `response` null or its
// buffer of `*size` bytes, written during the call.
unsafe extern "C" fn receive(
    context: *mut ffi::TSS2_TCTI_CONTEXT,
    size: *mut usize,
    response: *mut u8,
    timeout: i32,
) -> ffi::TSS2_RC {
    let body = |transport: &mut Transport| {
        let Some(mut size) = NonNull::new(size) else {
            return code(ffi::TSS2_BASE_RC_BAD_REFERENCE);
        };
        // SAFETY: TS-8: the ESAPI's place for the size, not null, this
        // call's alone.
        let size = unsafe { size.as_mut() };
        let into = NonNull::new(response).map(|response| {
            // SAFETY: TS-8: the ESAPI's buffer of `*size` bytes, not null,
            // written by this call alone.
            unsafe { core::slice::from_raw_parts_mut(response.as_ptr(), *size) }
        });
        let asked = into.is_some();
        match transport.receive(into, Wait::within(timeout)) {
            Ok(Received::Handed(length)) => {
                *size = length;
                ffi::TSS2_RC_SUCCESS
            }
            Ok(Received::Kept(length)) => {
                *size = length;
                if asked {
                    code(ffi::TSS2_BASE_RC_INSUFFICIENT_BUFFER)
                } else {
                    ffi::TSS2_RC_SUCCESS
                }
            }
            Ok(Received::Later) => code(ffi::TSS2_BASE_RC_TRY_AGAIN),
            Err(fault) => answer(&fault),
        }
    };
    // SAFETY: TS-8: the function's contract.
    unsafe { called(context, body) }
}

/// `finalize`: the channel closed; the context itself is its owner's to
/// free.
// SAFETY: TS-8: called with the interface's context (`called`'s contract).
unsafe extern "C" fn finalize(context: *mut ffi::TSS2_TCTI_CONTEXT) {
    let body = |transport: &mut Transport| {
        transport.finalised();
        ffi::TSS2_RC_SUCCESS
    };
    // SAFETY: TS-8: the function's contract.
    let _closed = unsafe { called(context, body) };
}

/// `cancel`: not implemented -- the kernel's resource manager cancels no
/// command it was handed.
// SAFETY: TS-8: called with the interface's context (`called`'s contract).
unsafe extern "C" fn cancel(context: *mut ffi::TSS2_TCTI_CONTEXT) -> ffi::TSS2_RC {
    let body = |_: &mut Transport| code(ffi::TSS2_BASE_RC_NOT_IMPLEMENTED);
    // SAFETY: TS-8: the function's contract.
    unsafe { called(context, body) }
}

/// `getPollHandles`: the descriptor the response comes on, waited for to
/// be readable, into `handles` where it is not null and holds `*count` of
/// them; their number written to `count`.
// SAFETY: TS-8: called with the interface's context (`called`'s
// contract), `count` its place for the number, and `handles` null or an
// array of `*count` of them, written during the call.
unsafe extern "C" fn get_poll_handles(
    context: *mut ffi::TSS2_TCTI_CONTEXT,
    handles: *mut ffi::TSS2_TCTI_POLL_HANDLE,
    count: *mut usize,
) -> ffi::TSS2_RC {
    let body = |transport: &mut Transport| {
        let Some(mut count) = NonNull::new(count) else {
            return code(ffi::TSS2_BASE_RC_BAD_REFERENCE);
        };
        // SAFETY: TS-8: the ESAPI's place for the number, not null, this
        // call's alone.
        let count = unsafe { count.as_mut() };
        let descriptor = transport
            .descriptor()
            .map(|descriptor| descriptor.as_raw_fd());
        let held = usize::from(descriptor.is_some());
        let room = *count;
        *count = held;
        let Some(handles) = NonNull::new(handles) else {
            return ffi::TSS2_RC_SUCCESS;
        };
        if room < held {
            return code(ffi::TSS2_BASE_RC_INSUFFICIENT_BUFFER);
        }
        if let Some(number) = descriptor {
            // poll(2)'s flag for a descriptor with something to read, as
            // `<poll.h>` says it, in `events`' own type.
            let Ok(events) = core::ffi::c_short::try_from(ffi::POLLIN) else {
                return code(ffi::TSS2_BASE_RC_GENERAL_FAILURE);
            };
            let handle = ffi::TSS2_TCTI_POLL_HANDLE {
                fd: number,
                events,
                revents: 0,
            };
            // SAFETY: TS-8: the ESAPI's array, not null, of at least one
            // handle, as `room` says.
            unsafe { handles.write(handle) };
        }
        ffi::TSS2_RC_SUCCESS
    };
    // SAFETY: TS-8: the function's contract.
    unsafe { called(context, body) }
}

/// `setLocality`: locality 0, between commands; any other not implemented.
// SAFETY: TS-8: called with the interface's context (`called`'s contract).
unsafe extern "C" fn set_locality(
    context: *mut ffi::TSS2_TCTI_CONTEXT,
    locality: u8,
) -> ffi::TSS2_RC {
    let body = |transport: &mut Transport| {
        if locality != 0 {
            return code(ffi::TSS2_BASE_RC_NOT_IMPLEMENTED);
        }
        transport
            .ready("setLocality")
            .map_or_else(|fault| answer(&fault), |()| ffi::TSS2_RC_SUCCESS)
    };
    // SAFETY: TS-8: the function's contract.
    unsafe { called(context, body) }
}

#[cfg(test)]
mod tests;
