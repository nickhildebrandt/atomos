// SPDX-License-Identifier: Apache-2.0

//! Linux-PAM, the login daemon's authentication (desktop-quality DQ-12:
//! the binding lives here, in the crate whose scope is the kernel and the
//! C library, so that CONTRIBUTING §3's exceptions stay four).
//!
//! The library is declared by hand from Linux-PAM 1.7's `security/
//! _pam_types.h` and `security/pam_appl.h`, as `atomos-multiprecision`
//! declares GMP's, and linked as Debian's `libpam.so.0`. Every function
//! here makes one call into the library, but for the conversation:
//! [`converse`] is the function PAM calls *back*, and it allocates the
//! answers PAM takes ownership of. The preconditions:
//!
//! - **PAM-1** A handle is the pointer `pam_start_confdir` wrote, owned by
//!   one [`Handle`] and by nothing else; it is handed to no call after
//!   `pam_end`, which only the handle's `Drop` makes, once. A handle is
//!   neither `Send` nor `Sync` (it holds a raw pointer), so it is used by
//!   the thread that started it alone, as Linux-PAM requires.
//! - **PAM-2** The conversation's `appdata_ptr` is the address of the
//!   boxed conversation the [`Handle`] owns, boxed twice so that the
//!   address stays where it is while the handle moves; the handle drops it
//!   only after `pam_end`, so it outlives every call PAM makes back.
//! - **PAM-3** PAM calls back with `count` pointers to messages, each a
//!   `struct pam_message` whose `msg` is a NUL-terminated string or null,
//!   alive for the call (Linux-PAM's layout: a pointer to an array of
//!   pointers, `pam_conv(3)`); [`converse`] refuses a count outside 1 to
//!   `PAM_MAX_NUM_MSG` and a null pointer before it reads anything.
//! - **PAM-4** What PAM is handed back is memory of the C library's
//!   allocator, which PAM frees: one array of `count` responses and each
//!   answer's bytes with its NUL after them, all from `malloc`, every
//!   response of the array written before PAM is handed it. A conversation
//!   that fails wipes each answer's copy it made, frees what it allocated
//!   and hands back nothing.
//! - **PAM-5** An item PAM is handed (`pam_set_item`) is a string of SC-1,
//!   which PAM copies; an item PAM hands back (`pam_get_item`) is read as
//!   a NUL-terminated string at once, before any other call on the handle
//!   could change it, and copied.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::ptr::NonNull;

use atomos_secret::Zeroize as _;

use crate::pam::Answer;

/// `PAM_SUCCESS`.
pub(crate) const SUCCESS: c_int = 0;
/// `PAM_BUF_ERR`: the memory ran out.
pub(crate) const BUF_ERR: c_int = 5;
/// `PAM_CONV_ERR`: the conversation failed.
pub(crate) const CONV_ERR: c_int = 19;
/// `PAM_MAX_NUM_MSG`: the most messages one conversation call carries.
pub(crate) const MAX_NUM_MSG: c_int = 32;
/// `PAM_MAX_RESP_SIZE`: the longest answer Linux-PAM's own modules take.
pub(crate) const MAX_RESP_SIZE: usize = 512;

/// `struct pam_message`.
#[repr(C)]
pub(crate) struct PamMessage {
    /// `msg_style`: `PAM_PROMPT_ECHO_OFF` and its kin.
    pub(crate) msg_style: c_int,
    /// `msg`: the text, NUL-terminated.
    pub(crate) msg: *const c_char,
}

/// `struct pam_response`.
#[repr(C)]
pub(crate) struct PamResponse {
    /// `resp`: the answer, NUL-terminated, PAM's to free; or null.
    resp: *mut c_char,
    /// `resp_retcode`: unused, zero.
    resp_retcode: c_int,
}

/// The conversation function's type, `pam_conv(3)`'s `conv`.
type Converse =
    extern "C" fn(c_int, *mut *const PamMessage, *mut *mut PamResponse, *mut c_void) -> c_int;

/// `struct pam_conv`.
#[repr(C)]
struct PamConv {
    /// `conv`.
    conv: Converse,
    /// `appdata_ptr`: the handle's conversation (PAM-2).
    appdata_ptr: *mut c_void,
}

/// `pam_handle_t`, opaque.
#[repr(C)]
struct PamHandleT {
    _opaque: [u8; 0],
}

#[link(name = "pam")]
// SAFETY: SC-17 -- the declarations are Linux-PAM 1.7's, in its headers'
// types: each pointer a `const` one where the header says `const`, each
// integer a `c_int`; a wrong declaration would be a call with the wrong
// arguments, which the tests of `crate::pam` would see fail against the
// library.
unsafe extern "C" {
    fn pam_start_confdir(
        service_name: *const c_char,
        user: *const c_char,
        pam_conversation: *const PamConv,
        confdir: *const c_char,
        pamh: *mut *mut PamHandleT,
    ) -> c_int;
    fn pam_end(pamh: *mut PamHandleT, pam_status: c_int) -> c_int;
    fn pam_authenticate(pamh: *mut PamHandleT, flags: c_int) -> c_int;
    fn pam_acct_mgmt(pamh: *mut PamHandleT, flags: c_int) -> c_int;
    fn pam_set_item(pamh: *mut PamHandleT, item_type: c_int, item: *const c_void) -> c_int;
    fn pam_get_item(pamh: *const PamHandleT, item_type: c_int, item: *mut *const c_void) -> c_int;
}

/// What a conversation is asked and answers, as the safe module gives it:
/// each message's style and text, and an answer for each, or none where
/// the conversation is to fail. An answer of `None` for a message is the
/// null `resp` that PAM's messages without a prompt are answered with.
pub(crate) trait Conversation {
    /// The answers to `messages`, one each, or `None` to fail.
    fn converse(&mut self, messages: &[(c_int, &CStr)]) -> Option<Vec<Option<Answer>>>;
}

/// An open PAM transaction: the handle, its conversation (PAM-2) and the
/// status `pam_end` is told.
pub(crate) struct Handle {
    /// The library's handle (PAM-1).
    pamh: NonNull<PamHandleT>,
    /// The status of the last call, which `pam_end` is told.
    last: c_int,
    /// The conversation, owned here and dropped after `pam_end` (PAM-2):
    /// declared after `pamh` and dropped explicitly in `Drop`.
    conversation: *mut Box<dyn Conversation>,
}

/// `pam_start_confdir(3)`: a transaction of `service` for `user`, its
/// stack read from `confdir`, or from `/etc/pam.d` where that is `None`.
pub(crate) fn start(
    service: &CStr,
    user: Option<&CStr>,
    conversation: Box<dyn Conversation>,
    confdir: Option<&CStr>,
) -> Result<Handle, c_int> {
    let conversation = Box::into_raw(Box::new(conversation));
    let pam_conv = PamConv {
        conv: converse,
        appdata_ptr: conversation.cast(),
    };
    let mut pamh: *mut PamHandleT = std::ptr::null_mut();
    // SAFETY: SC-1 for the service, the user and the directory, each null
    // where absent, as pam_start(3) takes them; the conversation structure
    // is copied by PAM, and its `appdata_ptr` is the box above (PAM-2); the
    // handle is written to a local pointer, owned below (PAM-1).
    let status = unsafe {
        pam_start_confdir(
            service.as_ptr(),
            user.map_or(std::ptr::null(), CStr::as_ptr),
            &raw const pam_conv,
            confdir.map_or(std::ptr::null(), CStr::as_ptr),
            &raw mut pamh,
        )
    };
    let started = NonNull::new(pamh).filter(|_| status == SUCCESS);
    let Some(pamh) = started else {
        // SAFETY: PAM-2 -- the box made above, which no handle owns, since
        // PAM made none or none it returned success for; Linux-PAM frees a
        // half-made handle itself before it returns an error.
        drop(unsafe { Box::from_raw(conversation) });
        return Err(status);
    };
    Ok(Handle {
        pamh,
        last: SUCCESS,
        conversation,
    })
}

impl Handle {
    /// `pam_authenticate(3)`.
    pub(crate) fn authenticate(&mut self, flags: c_int) -> c_int {
        // SAFETY: PAM-1 -- the handle is open and this thread's.
        self.last = unsafe { pam_authenticate(self.pamh.as_ptr(), flags) };
        self.last
    }

    /// `pam_acct_mgmt(3)`.
    pub(crate) fn acct_mgmt(&mut self, flags: c_int) -> c_int {
        // SAFETY: PAM-1.
        self.last = unsafe { pam_acct_mgmt(self.pamh.as_ptr(), flags) };
        self.last
    }

    /// `pam_set_item(3)` of a string item.
    pub(crate) fn set_item(&mut self, item: c_int, value: &CStr) -> c_int {
        // SAFETY: PAM-1, and PAM-5 for the string, which PAM copies.
        unsafe { pam_set_item(self.pamh.as_ptr(), item, value.as_ptr().cast()) }
    }

    /// `pam_get_item(3)` of a string item, copied; `None` where PAM holds
    /// none.
    pub(crate) fn get_item(&self, item: c_int) -> Result<Option<Vec<u8>>, c_int> {
        let mut value: *const c_void = std::ptr::null();
        // SAFETY: PAM-1, and a local pointer PAM writes the item's address
        // to.
        succeeded(unsafe { pam_get_item(self.pamh.as_ptr(), item, &raw mut value) })?;
        Ok(NonNull::new(value.cast_mut()).map(|value| {
            // SAFETY: PAM-5 -- a string item PAM holds, NUL-terminated,
            // read now and copied before any other call on the handle.
            unsafe { CStr::from_ptr(value.as_ptr().cast()) }
                .to_bytes()
                .to_vec()
        }))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: PAM-1 -- the handle's one `pam_end`, told the last
        // status, after which the handle is not used again.
        unsafe { pam_end(self.pamh.as_ptr(), self.last) };
        // SAFETY: PAM-2 -- the conversation `start` boxed, which PAM can
        // no longer call now that the transaction has ended.
        drop(unsafe { Box::from_raw(self.conversation) });
    }
}

/// A call's status: success, or the status itself.
fn succeeded(status: c_int) -> Result<(), c_int> {
    if status == SUCCESS {
        Ok(())
    } else {
        Err(status)
    }
}

/// `malloc(3)` of `size` bytes, or `None`.
fn allocate(size: usize) -> Option<NonNull<c_void>> {
    // SAFETY: SC-16, PAM-4 -- an integer the allocator checks; what it
    // returns is checked for null and handed to PAM, which frees it
    // (PAM-4).
    NonNull::new(unsafe { libc::malloc(size) })
}

/// `free(3)` of what [`allocate`] returned and PAM was not handed.
fn release(memory: NonNull<c_void>) {
    // SAFETY: PAM-4 -- memory of the C library's allocator, freed once, on
    // the path where PAM never received it.
    unsafe { libc::free(memory.as_ptr()) };
}

/// The answers as PAM takes them (PAM-4): an array of `count` responses
/// with each answer's bytes and their NUL, every allocation made through
/// `allocate`; `None`, with everything allocated given to `release` --
/// each answer's copy wiped first --, where one allocation failed or an
/// answer cannot be a C string.
fn responses(
    answers: &[Option<Answer>],
    allocate: &dyn Fn(usize) -> Option<NonNull<c_void>>,
    release: &dyn Fn(NonNull<c_void>),
) -> Option<NonNull<PamResponse>> {
    // No overflow: a slice of `answers.len()` answers, each larger than a
    // response, is already in memory.
    let array = allocate(std::mem::size_of::<PamResponse>() * answers.len())?.cast::<PamResponse>();
    let mut made: Vec<(NonNull<c_void>, usize)> = Vec::new();
    for (index, answer) in answers.iter().enumerate() {
        let resp = match answer {
            Some(answer) => {
                let bytes = answer.expose_secret();
                let copied = (!bytes.contains(&0) && bytes.len() <= MAX_RESP_SIZE)
                    .then(|| allocate(bytes.len() + 1))
                    .flatten();
                let Some(copy) = copied else {
                    for (copy, length) in made {
                        // SAFETY: PAM-4 -- a copy made above, `length` bytes
                        // of an answer, never handed to PAM.
                        unsafe {
                            std::slice::from_raw_parts_mut(copy.as_ptr().cast::<u8>(), length)
                        }
                        .zeroize();
                        release(copy);
                    }
                    release(array.cast());
                    return None;
                };
                // SAFETY: PAM-4 -- `copy` holds `len + 1` bytes; the answer
                // is copied into its first `len` and the NUL after them.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        copy.as_ptr().cast::<u8>(),
                        bytes.len(),
                    );
                    copy.as_ptr().cast::<u8>().add(bytes.len()).write(0);
                }
                made.push((copy, bytes.len()));
                copy.as_ptr().cast::<c_char>()
            }
            None => std::ptr::null_mut(),
        };
        // SAFETY: PAM-4 -- the array holds `answers.len()` responses, and
        // `index` is below that; each is written whole before PAM reads it.
        unsafe {
            array.as_ptr().add(index).write(PamResponse {
                resp,
                resp_retcode: 0,
            });
        }
    }
    Some(array)
}

/// The conversation PAM calls back (`pam_conv(3)`): the messages read
/// (PAM-3), handed to the handle's conversation (PAM-2), and its answers
/// handed back (PAM-4).
extern "C" fn converse(
    count: c_int,
    messages: *mut *const PamMessage,
    answers: *mut *mut PamResponse,
    data: *mut c_void,
) -> c_int {
    if !(1..=MAX_NUM_MSG).contains(&count) || messages.is_null() || answers.is_null() {
        return CONV_ERR;
    }
    let Some(conversation) = NonNull::new(data.cast::<Box<dyn Conversation>>()) else {
        return CONV_ERR;
    };
    let count = usize::try_from(count).unwrap_or(0);
    // SAFETY: PAM-3 -- `count` pointers, checked above to be 1 to 32 and
    // the array non-null.
    let pointers = unsafe { std::slice::from_raw_parts(messages, count) };
    let mut read = Vec::with_capacity(count);
    for pointer in pointers {
        let Some(message) = NonNull::new(pointer.cast_mut()) else {
            return CONV_ERR;
        };
        // SAFETY: PAM-3 -- a message PAM made for this call.
        let message = unsafe { message.as_ref() };
        let text = if message.msg.is_null() {
            c""
        } else {
            // SAFETY: PAM-3 -- its text, NUL-terminated, alive for the call.
            unsafe { CStr::from_ptr(message.msg) }
        };
        read.push((message.msg_style, text));
    }
    // SAFETY: PAM-2 -- the conversation the handle owns, alive while PAM
    // can call back, and borrowed by nothing else during the call: the
    // handle's methods that lead here hold it mutably.
    let conversation = unsafe { &mut *conversation.as_ptr() };
    let Some(given) = conversation
        .converse(&read)
        .filter(|given| given.len() == count)
    else {
        return CONV_ERR;
    };
    let Some(array) = responses(&given, &allocate, &release) else {
        return BUF_ERR;
    };
    // SAFETY: PAM-4 -- the pointer PAM gave to write the array's address to,
    // checked non-null above; PAM owns the array from here.
    unsafe { answers.write(array.as_ptr()) };
    SUCCESS
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::ffi::{CStr, c_int, c_void};
    use std::ptr::NonNull;

    use super::{
        BUF_ERR, CONV_ERR, Conversation, MAX_RESP_SIZE, PamMessage, PamResponse, SUCCESS, allocate,
        converse, release, responses, succeeded,
    };
    use crate::pam::Answer;

    /// A conversation that answers each message with its text reversed, or
    /// fails where `fail` is set, or answers one fewer than asked where
    /// `short` is.
    struct Echo {
        fail: bool,
        short: bool,
        asked: Vec<(c_int, String)>,
    }

    impl Conversation for Echo {
        fn converse(&mut self, messages: &[(c_int, &CStr)]) -> Option<Vec<Option<Answer>>> {
            self.asked.extend(
                messages
                    .iter()
                    .map(|(style, text)| (*style, text.to_string_lossy().into_owned())),
            );
            if self.fail {
                return None;
            }
            let mut answers: Vec<Option<Answer>> = messages
                .iter()
                .map(|(style, text)| {
                    (*style == 1).then(|| {
                        let reversed: Vec<u8> = text.to_bytes().iter().rev().copied().collect();
                        atomos_secret::bytes(&reversed)
                    })
                })
                .collect();
            if self.short {
                answers.pop();
            }
            Some(answers)
        }
    }

    fn boxed(echo: Echo) -> *mut Box<dyn Conversation> {
        Box::into_raw(Box::new(Box::new(echo) as Box<dyn Conversation>))
    }

    fn unboxed(data: *mut Box<dyn Conversation>) {
        // SAFETY: PAM-2 -- test-only: the box `boxed` made, released once.
        drop(unsafe { Box::from_raw(data) });
    }

    /// Reads back and frees an array `converse` handed out.
    fn taken(array: *mut PamResponse, count: usize) -> Vec<Option<Vec<u8>>> {
        let mut read = Vec::new();
        for index in 0..count {
            // SAFETY: PAM-4 -- test-only: the array converse allocated,
            // `count` long.
            let response = unsafe { array.add(index).read() };
            read.push(NonNull::new(response.resp).map(|resp| {
                // SAFETY: PAM-4 -- test-only: an answer converse wrote,
                // NUL-terminated.
                let bytes = unsafe { CStr::from_ptr(resp.as_ptr()) }.to_bytes().to_vec();
                release(resp.cast());
                bytes
            }));
        }
        release(NonNull::new(array.cast()).expect("an array"));
        read
    }

    /// The conversation reached through its `appdata_ptr` answers each prompt,
    /// and the answers are handed back as an array and strings of the C
    /// library's allocator.
    ///
    /// Verifies: PAM-2, PAM-4
    #[test]
    fn a_conversation_s_answers_are_handed_back_in_the_c_library_s_memory() {
        let data = boxed(Echo {
            fail: false,
            short: false,
            asked: Vec::new(),
        });
        let secret = PamMessage {
            msg_style: 1,
            msg: c"Password: ".as_ptr(),
        };
        let information = PamMessage {
            msg_style: 4,
            msg: std::ptr::null(),
        };
        let mut pointers = [&raw const secret, &raw const information];
        let mut array: *mut PamResponse = std::ptr::null_mut();
        let status = converse(2, pointers.as_mut_ptr(), &raw mut array, data.cast());
        assert_eq!(status, SUCCESS);
        assert_eq!(taken(array, 2), [Some(b" :drowssaP".to_vec()), None]);
        // SAFETY: PAM-2 -- test-only: the box is still this test's.
        let asked = unsafe { &*data.cast::<Box<Echo>>() }.asked.clone();
        assert_eq!(asked, [(1, "Password: ".to_owned()), (4, String::new())]);
        unboxed(data);
    }

    /// A count outside 1 to `PAM_MAX_NUM_MSG`, or a null pointer for the
    /// messages, the answers, the conversation or a message, is refused before
    /// anything is read.
    ///
    /// Verifies: PAM-3
    #[test]
    fn a_conversation_refuses_what_pam_never_sends() {
        let data = boxed(Echo {
            fail: false,
            short: false,
            asked: Vec::new(),
        });
        let message = PamMessage {
            msg_style: 1,
            msg: c"x".as_ptr(),
        };
        let mut pointers = [&raw const message];
        let mut array: *mut PamResponse = std::ptr::null_mut();
        for count in [0, -1, 33] {
            assert_eq!(
                converse(count, pointers.as_mut_ptr(), &raw mut array, data.cast()),
                CONV_ERR
            );
        }
        let messages = pointers.as_mut_ptr();
        assert_eq!(
            converse(1, std::ptr::null_mut(), &raw mut array, data.cast()),
            CONV_ERR
        );
        assert_eq!(
            converse(1, messages, std::ptr::null_mut(), data.cast()),
            CONV_ERR
        );
        assert_eq!(
            converse(1, messages, &raw mut array, std::ptr::null_mut()),
            CONV_ERR
        );
        let mut nothing = [std::ptr::null::<PamMessage>()];
        assert_eq!(
            converse(1, nothing.as_mut_ptr(), &raw mut array, data.cast()),
            CONV_ERR
        );
        assert!(array.is_null(), "nothing handed back");
        unboxed(data);
    }

    /// Verifies: REQ-LOGIN-44. Technique: fault-injection.
    /// Oracle: specification (`PAM_CONV_ERR`, and no array handed back).
    ///
    /// A conversation that fails, or answers fewer messages than it was asked,
    /// hands PAM back nothing.
    ///
    /// Verifies: PAM-4
    #[test]
    fn a_conversation_that_fails_or_answers_short_hands_back_nothing() {
        let message = PamMessage {
            msg_style: 1,
            msg: c"x".as_ptr(),
        };
        let mut pointers = [&raw const message];
        for (fail, short) in [(true, false), (false, true)] {
            let data = boxed(Echo {
                fail,
                short,
                asked: Vec::new(),
            });
            let mut array: *mut PamResponse = std::ptr::null_mut();
            assert_eq!(
                converse(1, pointers.as_mut_ptr(), &raw mut array, data.cast()),
                CONV_ERR
            );
            assert!(array.is_null());
            unboxed(data);
        }
    }

    #[test]
    fn an_answer_that_cannot_be_a_c_string_is_a_buffer_error() {
        // A NUL inside, or longer than PAM's modules take: PAM is handed
        // nothing, and what was allocated for it is freed (valgrind-clean
        // under the memory stage).
        struct Bad(Vec<u8>);
        impl Conversation for Bad {
            fn converse(&mut self, _: &[(c_int, &CStr)]) -> Option<Vec<Option<Answer>>> {
                Some(vec![
                    Some(atomos_secret::bytes(b"fine")),
                    Some(atomos_secret::bytes(&self.0)),
                ])
            }
        }
        let message = PamMessage {
            msg_style: 1,
            msg: c"x".as_ptr(),
        };
        let mut pointers = [&raw const message, &raw const message];
        for bad in [b"a\0b".to_vec(), vec![b'a'; MAX_RESP_SIZE + 1]] {
            let data = Box::into_raw(Box::new(Box::new(Bad(bad)) as Box<dyn Conversation>));
            let mut array: *mut PamResponse = std::ptr::null_mut();
            assert_eq!(
                converse(2, pointers.as_mut_ptr(), &raw mut array, data.cast()),
                BUF_ERR
            );
            assert!(array.is_null());
            unboxed(data);
        }
    }

    /// Where an allocation fails, every block made before is wiped and freed
    /// and nothing is handed back, and the allocator refuses a size no address
    /// space holds.
    ///
    /// Verifies: PAM-4, SC-16
    #[test]
    fn the_answers_are_released_when_an_allocation_fails() {
        // The allocator fails at its n-th call: the array first, then each
        // answer; whatever was made before is freed, and nothing returned.
        for failing in 0..3 {
            let calls = Cell::new(0);
            let counted = |size: usize| -> Option<NonNull<c_void>> {
                let call = calls.get();
                calls.set(call + 1);
                if call == failing {
                    None
                } else {
                    allocate(size)
                }
            };
            let answers: [Option<Answer>; 3] = [
                Some(atomos_secret::bytes(b"one")),
                None,
                Some(atomos_secret::bytes(b"two")),
            ];
            // Each block released read first: an answer's copy is wiped
            // before it goes back to the allocator.
            let released = std::cell::RefCell::new(Vec::new());
            let read = |memory: NonNull<c_void>| {
                // SAFETY: PAM-4 -- test-only: a block `allocate` made, of
                // three bytes at least -- an answer's copy, or an array of
                // responses.
                let first = unsafe { std::slice::from_raw_parts(memory.as_ptr().cast::<u8>(), 3) };
                released.borrow_mut().push(first.to_vec());
                release(memory);
            };
            assert!(
                responses(&answers, &counted, &read).is_none(),
                "failing at {failing}"
            );
            let released = released.into_inner();
            assert_eq!(released.len(), failing, "failing at {failing}");
            assert!(
                released.iter().all(|first| first != b"one"),
                "failing at {failing}: {released:?}"
            );
        }
        // A status is success, or itself.
        assert_eq!(succeeded(SUCCESS), Ok(()));
        assert_eq!(succeeded(BUF_ERR), Err(BUF_ERR));
        // The C library's allocator refuses what no address space holds.
        assert!(allocate(usize::MAX).is_none());
    }
}
