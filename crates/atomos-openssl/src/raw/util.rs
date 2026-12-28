// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! What several modules of the safe layer share: the passphrase callback
//! and its state, an owner or a borrowed form of a pointer that may be null,
//! slices over OpenSSL's buffers, and the check of a reference count taken.

use std::any::Any;
use std::ffi::{c_char, c_int, c_void};
use std::panic::{self, AssertUnwindSafe};
use std::{ptr, slice};

use crate::error::ErrorStack;
use crate::raw::foreign::{ForeignType, ForeignTypeRef};

/// What a passphrase callback reaches through OpenSSL's pointer: the
/// caller's closure, until it is called, and the panic it raised, if it did,
/// to be resumed once OpenSSL has returned (OS-8).
pub(crate) struct CallbackState<F> {
    /// The caller's closure; taken out when OpenSSL calls for it.
    callback: Option<F>,
    /// The panic the closure raised while OpenSSL's frames were on the
    /// stack, resumed when the state is dropped.
    panic: Option<Box<dyn Any + Send + 'static>>,
}

impl<F> CallbackState<F> {
    /// The state of `callback`, not yet called.
    pub(crate) fn new(callback: F) -> Self {
        CallbackState {
            callback: Some(callback),
            panic: None,
        }
    }
}

impl<F> Drop for CallbackState<F> {
    /// Resumes the closure's panic, now that OpenSSL has returned.
    fn drop(&mut self) {
        if let Some(panic) = self.panic.take() {
            panic::resume_unwind(panic);
        }
    }
}

/// The answer of a passphrase callback that refuses: OpenSSL reads no
/// passphrase and fails the read (`PEM_R_BAD_PASSWORD_READ`). 0 would be a
/// passphrase, the empty one, which opens a key encrypted under it.
const REFUSED: c_int = -1;

/// The passphrase callback of every PEM reader not handed a passphrase
/// (`pem_password_cb`): refuses, so that an encrypted PEM is refused, never
/// read under the empty passphrase and never asked for on the terminal, as
/// OpenSSL's default callback would.
pub(crate) extern "C" fn refuse_passphrase(
    _buffer: *mut c_char,
    _size: c_int,
    _writing: c_int,
    _state: *mut c_void,
) -> c_int {
    REFUSED
}

/// The passphrase callback of the PEM readers (`pem_password_cb`): hands the
/// caller's closure OpenSSL's buffer, zeroed, and answers the length it
/// wrote -- or refuses, so that the read fails, where the closure answers
/// an error, a length beyond the buffer, or panics, or where it was called
/// before (OpenSSL's decoders keep the first answer).
///
/// # Safety
///
/// `buffer` is valid for writes of `size` bytes, and `state` points to a
/// `CallbackState<F>` that lives for the call and is reached through no
/// other reference meanwhile: what the reader that is handed this function
/// and `state` together guarantees.
// SAFETY: OS-8: called by OpenSSL alone, as the reader's caller set it up;
// the `# Safety` above is what that caller guarantees.
pub(crate) unsafe extern "C" fn invoke_passphrase_callback<F>(
    buffer: *mut c_char,
    size: c_int,
    _writing: c_int,
    state: *mut c_void,
) -> c_int
where
    F: FnOnce(&mut [u8]) -> Result<usize, ErrorStack>,
{
    // SAFETY: OS-8: the function's contract: `state` is the reader's
    // `CallbackState<F>`, live for the call and reached by nothing else.
    let state = unsafe { &mut *state.cast::<CallbackState<F>>() };
    // OpenSSL's size is never negative; were it, the buffer is empty.
    let capacity = usize::try_from(size).unwrap_or(0);
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: OS-6: the function's contract: `buffer` holds `capacity`
        // bytes for writes; they are zeroed before the closure sees them,
        // since OpenSSL leaves them uninitialised.
        let passphrase = unsafe { zeroed_slice_from_raw_parts_mut(buffer.cast::<u8>(), capacity) };
        state
            .callback
            .take()
            .map_or(Ok(None), |callback| callback(passphrase).map(Some))
    }));
    match result {
        Ok(Ok(Some(length))) if length <= capacity => c_int::try_from(length).unwrap_or(REFUSED),
        Ok(Ok(_) | Err(_)) => REFUSED,
        Err(panic) => {
            state.panic = Some(panic);
            REFUSED
        }
    }
}

/// An owner of a pointer OpenSSL answered that may be null.
pub(crate) trait ForeignTypeExt: ForeignType {
    /// The owner of `ptr`, or none where it is null (OS-4).
    ///
    /// # Safety
    ///
    /// `ptr` is null, or as [`ForeignType::from_ptr`] requires.
    // SAFETY: OS-4: the null check is the function's own; the rest is the
    // caller's contract.
    unsafe fn from_ptr_opt(ptr: *mut Self::CType) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            // SAFETY: OS-4: not null, checked above; OS-5: the caller hands
            // the reference over, by the contract.
            Some(unsafe { Self::from_ptr(ptr) })
        }
    }
}

impl<FT: ForeignType> ForeignTypeExt for FT {}

/// A borrowed form of a `const` pointer OpenSSL answered, which may be
/// null.
pub(crate) trait ForeignTypeRefExt: ForeignTypeRef {
    /// The object at `ptr`, borrowed for `'a`; OpenSSL's `get0` functions
    /// answer `const` pointers to objects only read through them.
    ///
    /// # Safety
    ///
    /// As [`ForeignTypeRef::from_ptr`] requires.
    // SAFETY: OS-3: the caller's contract.
    unsafe fn from_const_ptr<'a>(ptr: *const Self::CType) -> &'a Self {
        // SAFETY: OS-3: the caller's contract; a shared borrowed form
        // changes nothing through the pointer.
        unsafe { Self::from_ptr(ptr.cast_mut()) }
    }

    /// [`from_const_ptr`](Self::from_const_ptr), or none where `ptr` is
    /// null (OS-4).
    ///
    /// # Safety
    ///
    /// `ptr` is null, or as [`ForeignTypeRef::from_ptr`] requires.
    // SAFETY: OS-4: the null check is the function's own; the rest is the
    // caller's contract.
    unsafe fn from_const_ptr_opt<'a>(ptr: *const Self::CType) -> Option<&'a Self> {
        if ptr.is_null() {
            None
        } else {
            // SAFETY: OS-4: not null, checked above; OS-3: the caller's
            // contract.
            Some(unsafe { Self::from_const_ptr(ptr) })
        }
    }
}

impl<FT: ForeignTypeRef> ForeignTypeRefExt for FT {}

/// `slice::from_raw_parts`, where `data` may be null if `length` is 0, as
/// OpenSSL answers an empty buffer.
///
/// # Safety
///
/// Unless `length` is 0, `data` is valid for reads of `length` elements,
/// initialised, and not changed for `'a`.
// SAFETY: OS-6: the caller's contract.
pub(crate) unsafe fn from_raw_parts<'a, T>(data: *const T, length: usize) -> &'a [T] {
    if length == 0 {
        &[]
    } else {
        // SAFETY: OS-6: the caller's contract, for a length that is not 0.
        unsafe { slice::from_raw_parts(data, length) }
    }
}

/// `slice::from_raw_parts_mut`, where `data` may be null if `length` is 0.
///
/// # Safety
///
/// Unless `length` is 0, `data` is valid for reads and writes of `length`
/// elements, initialised, and reached by nothing else for `'a`.
// SAFETY: OS-6: the caller's contract.
pub(crate) unsafe fn from_raw_parts_mut<'a, T>(data: *mut T, length: usize) -> &'a mut [T] {
    if length == 0 {
        &mut []
    } else {
        // SAFETY: OS-6: the caller's contract, for a length that is not 0.
        unsafe { slice::from_raw_parts_mut(data, length) }
    }
}

/// The `length` bytes at `data`, zeroed first: OpenSSL hands a callback
/// output buffers it has not initialised, which safe code must not read as
/// they are. `data` may be null if `length` is 0.
///
/// # Safety
///
/// Unless `length` is 0, `data` is valid for writes of `length` bytes and
/// reached by nothing else for `'a`.
// SAFETY: OS-6: the caller's contract.
pub(crate) unsafe fn zeroed_slice_from_raw_parts_mut<'a>(
    data: *mut u8,
    length: usize,
) -> &'a mut [u8] {
    if length != 0 {
        // SAFETY: OS-6: the caller's contract: `length` bytes for writes.
        unsafe { ptr::write_bytes(data, 0, length) };
    }
    // SAFETY: OS-6: the caller's contract, and every byte now initialised.
    unsafe { from_raw_parts_mut(data, length) }
}

/// Checks the answer of an OpenSSL `*_up_ref` function, and aborts the
/// process where it failed.
///
/// `*_up_ref` increments the reference count and answers 0 where the new
/// count is not above 1, which happens only when the count overflowed
/// (owners leaked with `mem::forget`). The count has changed by then, so a
/// panic would not do: a caller could catch it and keep incrementing until
/// the count wrapped to a small number, and the object would be freed while
/// references to it are live (OS-5). Like `Arc`, the process aborts.
#[inline]
pub(crate) fn check_up_ref(answer: c_int) {
    if answer != 1 {
        std::process::abort();
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::{c_char, c_int, c_void};
    use std::ptr;

    use super::{
        CallbackState, ForeignTypeExt, ForeignTypeRefExt, check_up_ref, from_raw_parts,
        from_raw_parts_mut, invoke_passphrase_callback, zeroed_slice_from_raw_parts_mut,
    };
    use crate::cipher::{Cipher, CipherRef};
    use crate::cipher_ctx::CipherCtx;
    use crate::error::{ErrorStack, Refusal};
    use crate::raw::foreign::{ForeignType, ForeignTypeRef};

    /// A callback as a function pointer, a type a test can name for the
    /// state it hands over.
    type Callback = fn(&mut [u8]) -> Result<usize, ErrorStack>;

    /// The callback's answer for a closure, OpenSSL's buffer of `size`
    /// bytes (filled with 0xff, as uninitialised memory may be), and what
    /// the buffer holds afterwards.
    fn answered<F>(callback: F, size: usize) -> (c_int, Vec<u8>)
    where
        F: FnOnce(&mut [u8]) -> Result<usize, ErrorStack>,
    {
        let mut buffer = vec![0xff_u8; size];
        let mut state = CallbackState::new(callback);
        // SAFETY: OS-6, OS-8: the buffer holds `size` bytes and the state
        // lives for the call, reached by nothing else.
        let answer = unsafe {
            invoke_passphrase_callback::<F>(
                buffer.as_mut_ptr().cast::<c_char>(),
                c_int::try_from(size).expect("a small size"),
                0,
                ptr::from_mut(&mut state).cast::<c_void>(),
            )
        };
        drop(state);
        (answer, buffer)
    }

    /// Verifies: OS-8, OS-6. Technique: partition. Oracle: specification.
    #[test]
    fn the_callback_sees_a_zeroed_buffer_and_its_length_is_answered() {
        let (answer, buffer) = answered(
            |passphrase: &mut [u8]| {
                assert!(passphrase.iter().all(|&byte| byte == 0), "zeroed first");
                passphrase[..6].copy_from_slice(b"secret");
                Ok(6)
            },
            16,
        );
        assert_eq!(answer, 6);
        assert_eq!(&buffer[..6], b"secret");
    }

    /// Verifies: OS-6. Technique: boundary. Oracle: specification.
    ///
    /// A passphrase's length beyond the buffer OpenSSL handed over is no
    /// passphrase: OpenSSL is never told it wrote more than the buffer
    /// holds. Inputs: boundary values (the buffer's length, one more).
    #[test]
    fn a_length_beyond_the_buffer_is_refused() {
        let (answer, _) = answered(|_: &mut [u8]| Ok(17), 16);
        assert_eq!(answer, -1);
        let (answer, _) = answered(|_: &mut [u8]| Ok(16), 16);
        assert_eq!(answer, 16, "the whole buffer is within it");
    }

    /// Verifies: OS-8. Technique: fault-injection. Oracle: specification.
    #[test]
    fn an_error_of_the_callback_is_refused() {
        let (answer, _) = answered(
            |_: &mut [u8]| {
                Err(ErrorStack::refused(Refusal::Unsupported(
                    "no passphrase to hand",
                )))
            },
            16,
        );
        assert_eq!(answer, -1);
    }

    /// Verifies: OS-8. Technique: partition. Oracle: specification.
    #[test]
    fn the_reader_handed_no_passphrase_refuses_whatever_it_is_asked() {
        let mut buffer = [0_u8; 8];
        let answer =
            super::refuse_passphrase(buffer.as_mut_ptr().cast::<c_char>(), 8, 0, ptr::null_mut());
        assert_eq!(answer, -1);
        assert_eq!(buffer, [0; 8], "nothing written");
    }

    /// Verifies: OS-8. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_second_call_is_refused() {
        let mut buffer = [0_u8; 8];
        let callback: Callback = |_| Ok(1);
        let mut state = CallbackState::new(callback);
        let mut call = || {
            // SAFETY: OS-6, OS-8: the buffer holds 8 bytes and the state
            // lives for the call, reached by nothing else.
            unsafe {
                invoke_passphrase_callback::<Callback>(
                    buffer.as_mut_ptr().cast::<c_char>(),
                    8,
                    0,
                    ptr::from_mut(&mut state).cast::<c_void>(),
                )
            }
        };
        assert_eq!(call(), 1);
        assert_eq!(call(), -1);
    }

    /// Verifies: OS-6. Technique: boundary. Oracle: specification.
    #[test]
    fn a_negative_size_is_an_empty_buffer() {
        let callback: Callback = |passphrase| Ok(passphrase.len());
        let mut state = CallbackState::new(callback);
        // SAFETY: OS-8: the state lives for the call; a null buffer of no
        // bytes is never touched.
        let answer = unsafe {
            invoke_passphrase_callback::<Callback>(
                ptr::null_mut(),
                -1,
                0,
                ptr::from_mut(&mut state).cast::<c_void>(),
            )
        };
        assert_eq!(answer, 0);
    }

    /// Verifies: OS-8, REQ-CRYPTO-276. Technique: fault-injection. Oracle: specification.
    ///
    /// A panic of the callback never unwinds into OpenSSL: it is caught,
    /// kept in the callback's state, and resumed once the state goes, after
    /// OpenSSL returned.
    #[test]
    fn a_panic_of_the_callback_is_kept_and_resumed_when_its_state_goes() {
        let resumed = std::panic::catch_unwind(|| {
            let (answer, _) = answered(|_: &mut [u8]| panic!("the callback's own panic"), 8);
            answer
        })
        .expect_err("the panic resumed");
        assert_eq!(
            resumed.downcast_ref::<&str>(),
            Some(&"the callback's own panic")
        );
    }

    /// Verifies: OS-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_null_pointer_is_no_owner_and_no_borrowed_form() {
        // SAFETY: OS-4: null, which the functions check for.
        assert!(unsafe { CipherCtx::from_ptr_opt(ptr::null_mut()) }.is_none());
        // SAFETY: OS-4: null, which the functions check for.
        assert!(unsafe { CipherRef::from_const_ptr_opt(ptr::null()) }.is_none());
    }

    /// Verifies: OS-4, OS-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_pointer_that_is_not_null_is_owned_or_borrowed() {
        let context = CipherCtx::new().expect("a cipher context");
        let pointer = context.as_ptr();
        std::mem::forget(context);
        // SAFETY: OS-4, OS-5: the forgotten owner's one reference is handed
        // to the new owner, which frees it.
        let owner = unsafe { CipherCtx::from_ptr_opt(pointer) }.expect("an owner");
        assert_eq!(owner.as_ptr(), pointer);
        let cipher = Cipher::fetch(c"AES-256-GCM").expect("AES-256-GCM");
        // SAFETY: OS-3: the cipher lives to the end of the test.
        let borrowed = unsafe { CipherRef::from_const_ptr_opt(cipher.as_ptr().cast_const()) };
        assert_eq!(borrowed.map(ForeignTypeRef::as_ptr), Some(cipher.as_ptr()));
    }

    /// Verifies: OS-6. Technique: boundary. Oracle: specification.
    #[test]
    fn an_empty_buffer_may_be_null_and_any_other_is_its_bytes() {
        // SAFETY: OS-6: a length of 0, for which null is allowed.
        assert_eq!(unsafe { from_raw_parts::<u8>(ptr::null(), 0) }, [0_u8; 0]);
        // SAFETY: OS-6: a length of 0, for which null is allowed.
        let empty = unsafe { from_raw_parts_mut::<u8>(ptr::null_mut(), 0) };
        assert_eq!(empty, [0_u8; 0]);
        // SAFETY: OS-6: a length of 0, for which null is allowed.
        let zeroed = unsafe { zeroed_slice_from_raw_parts_mut(ptr::null_mut(), 0) };
        assert_eq!(zeroed, [0_u8; 0]);
        let bytes = [1_u8, 2, 3];
        // SAFETY: OS-6: the array holds the 3 bytes read.
        assert_eq!(unsafe { from_raw_parts(bytes.as_ptr(), 3) }, &bytes);
        let mut bytes = [1_u8, 2, 3];
        // SAFETY: OS-6: the array holds the 3 bytes written.
        let written = unsafe { from_raw_parts_mut(bytes.as_mut_ptr(), 3) };
        written[0] = 9;
        assert_eq!(bytes, [9, 2, 3]);
    }

    /// Verifies: OS-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_reference_taken_is_let_pass() {
        check_up_ref(1);
    }

    /// The variable that tells the test program, started again, to be the
    /// process whose reference count overflowed.
    const OVERFLOWED: &str = "ATOMOS_OPENSSL_TEST_UP_REF_OVERFLOWED";

    /// Verifies: OS-5. Technique: fault-injection. Oracle: observation.
    ///
    /// OS-5: a reference count that overflowed ends the process at once,
    /// by `SIGABRT`, never a panic a caller could catch and go on from. The
    /// process is one of its own, the test program started again; the
    /// coverage stage's counters are mapped into a file (LLVM's continuous
    /// mode), so the line it ran is counted although no exit handler runs.
    #[test]
    fn a_reference_count_that_overflowed_aborts_the_process() {
        if std::env::var_os(OVERFLOWED).is_some() {
            // The answer an `*_up_ref` gives where the new count is not
            // above 1; a caught panic here would let the test pass.
            let _ = std::panic::catch_unwind(|| check_up_ref(0));
            return;
        }
        let program = std::env::current_exe().expect("the test program");
        let run = atomos_testkit::run::command(&program)
            .args([
                "--exact",
                "raw::util::tests::a_reference_count_that_overflowed_aborts_the_process",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(OVERFLOWED, "1")
            .output()
            .expect("the test program started again");
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&run.status),
            Some(libc::SIGABRT),
            "{}\n{}\n{}",
            run.status,
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
    }
}
