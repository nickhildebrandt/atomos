// SPDX-License-Identifier: GPL-3.0-or-later

//! The foreign call into Giac, Debian's `libgiac.so.0`, and the only module
//! of this crate that may say `unsafe`: CONTRIBUTING §3's fifth granted
//! exception (decision 0204).
//!
//! Giac is C++. Its one function with C linkage that evaluates is
//! `caseval`, declared in `giac/gen.h` (Giac 1.9.0.93, lines 1745 to 1747)
//! as `extern "C" const char * caseval(const char *)`: a text in, the
//! printed answer out. Everything else of the library -- `giac::gen`,
//! `giac::context`, C++ exceptions -- would need a shim in C++, which this
//! crate does not compile (decision 0204). One function here calls it,
//! [`evaluate`], under the preconditions named once below, so that each
//! `SAFETY:` comment says only which it relies on; each has a test that
//! names it.
//!
//! - **GI-1** `caseval` is declared as `gen.h` declares it and linked by
//!   name from `libgiac.so.0`, the soname of Debian's `libgiac0t64`
//!   1.9.0.93, which exports it unmangled.
//! - **GI-2** The text handed in is a `CStr`, borrowed for the whole call:
//!   it ends at its one zero byte, which `caseval` reads it up to.
//! - **GI-3** What `caseval` returns points into its own storage -- a
//!   `static std::string`'s buffer, or a literal -- and stays valid only
//!   until its next call (`gen.cc`, lines 16643 to 16645). It is never
//!   null on any path of the function, and it is copied whole before the
//!   lock of GI-4 is let go.
//! - **GI-4** One call at a time in the whole process: `caseval` keeps its
//!   context and its answer in statics, starts and joins a thread of its
//!   own, and is not re-entrant. [`CALLER`] is locked over every call.
//! - **GI-5** The text is never `caseval contextptr`, which `caseval`
//!   answers with the address of its context cast to a text -- no text to
//!   read. An [`Input`] cannot be it.
//! - **GI-6** `caseval`'s watchdog never fires: where an evaluation outlasts
//!   its time, it cancels the evaluating thread asynchronously
//!   (`pthread_cancel`, `gen.cc`, line 16827), which leaves Giac's locks,
//!   its reference counts and the allocator in any state -- measured, the
//!   process ends in "double free or corruption" (decision 0204). Before
//!   its first evaluation the process sets the time to the longest
//!   `caseval` takes, 1,439 seconds, and an [`Input`] never sets it again:
//!   its grammar holds no space, so neither of `caseval`'s prefixes, and
//!   no word of Giac's language but the allow-list's, of which no setting
//!   but the unit of angles;
//!   the process that evaluates is ended by its parent long before
//!   (CONTRIBUTING §3, decision 0204: Giac runs in a helper process alone).

// The one place this crate lifts the lint, and the reason §3 names this file.
#![expect(
    clippy::allow_attributes_without_reason,
    reason = "the one `allow(unsafe_code)` of CONTRIBUTING section 3 in this crate, worded as it words it and as its CI stage counts it"
)]
#![allow(unsafe_code)] // §3, decision 0204: the call into Giac's caseval, and nothing beyond it.

use std::ffi::{CStr, c_char};
use std::sync::{Mutex, PoisonError};

use crate::input::Input;

// The one function of Giac's this crate declares, linked by name from
// `libgiac.so.0`.
#[link(name = "giac")]
// SAFETY: GI-1, the declaration is `giac/gen.h`'s, with C linkage; it takes
// a zero-ended text and returns a pointer into Giac's own storage (GI-2,
// GI-3).
unsafe extern "C" {
    fn caseval(text: *const c_char) -> *const c_char;
}

/// The setting that keeps `caseval`'s watchdog out of reach (GI-6): its
/// longest time, in seconds.
const WATCHDOG: &CStr = c"timeout 1439";

/// What `caseval` answers [`WATCHDOG`] with.
const WATCHDOG_SET: &[u8] = b"Max eval time set to 1439.0";

/// The one caller of `caseval` at a time (GI-4), and whether the watchdog
/// is out of reach (GI-6). The flag is set only after `caseval` said so,
/// so a lock poisoned by a panic elsewhere holds a true flag still.
static CALLER: Mutex<bool> = Mutex::new(false);

/// Why `caseval` was not asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Failure {
    /// `caseval` answered the watchdog's setting with something else.
    Watchdog(Vec<u8>),
}

/// Giac's answer to `input`, copied: the watchdog's time set first, where
/// this process has not yet set it.
pub(crate) fn evaluate(input: &Input) -> Result<Vec<u8>, Failure> {
    let mut prepared = CALLER.lock().unwrap_or_else(PoisonError::into_inner);
    if !*prepared {
        watchdog_set(call(WATCHDOG))?;
        *prepared = true;
    }
    Ok(call(input.as_c_str()))
}

/// Whether `caseval` said the watchdog's time is set as asked.
fn watchdog_set(said: Vec<u8>) -> Result<(), Failure> {
    if said == WATCHDOG_SET {
        Ok(())
    } else {
        Err(Failure::Watchdog(said))
    }
}

/// One call of `caseval`, its answer copied; [`CALLER`] held by the caller.
fn call(text: &CStr) -> Vec<u8> {
    // SAFETY: GI-1; GI-2, the text is a `CStr` borrowed for the call; GI-4,
    // the caller holds `CALLER`; GI-5, the text is an `Input`'s or the
    // watchdog's setting, never `caseval contextptr`; GI-6, the watchdog
    // was set first, or this is its setting.
    let answer = unsafe { caseval(text.as_ptr()) };
    // SAFETY: GI-3, a zero-ended text in Giac's storage, never null, valid
    // until the next call, which GI-4 keeps from happening before it is
    // copied here.
    unsafe { CStr::from_ptr(answer) }.to_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::{CALLER, Failure, WATCHDOG, WATCHDOG_SET, call, evaluate, watchdog_set};
    use crate::input::Input;

    /// An input of a text the tests write.
    fn input(text: &str) -> Input {
        Input::new(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// `caseval` is found by name in `libgiac.so.0` and, called through its
    /// declaration, answers a sum with its value.
    ///
    /// Verifies: GI-1
    #[test]
    fn gi_1_caseval_is_linked_and_evaluates() {
        assert_eq!(evaluate(&input("1+1")), Ok(b"2".to_vec()));
    }

    /// An input ends at its one zero byte, and Giac evaluates the text before
    /// it and nothing beyond.
    ///
    /// Verifies: GI-2
    #[test]
    fn gi_2_the_text_is_read_up_to_its_one_zero_byte() {
        let text = input("6*7");
        assert_eq!(text.as_c_str().to_bytes_with_nul(), b"6*7\0");
        assert_eq!(evaluate(&text), Ok(b"42".to_vec()));
    }

    /// Two answers asked one after the other are each whole: the first was
    /// copied before the second call reused Giac's storage.
    ///
    /// Verifies: GI-3
    #[test]
    fn gi_3_an_answer_is_copied_before_the_next_call_overwrites_it() {
        let first = evaluate(&input("2^64"));
        let second = evaluate(&input("3^40"));
        assert_eq!(first, Ok(b"18446744073709551616".to_vec()));
        assert_eq!(second, Ok(b"12157665459056928801".to_vec()));
    }

    /// Eight threads ask Giac at once, and each gets the answer to its own
    /// question, as one call at a time gives.
    ///
    /// Verifies: GI-4
    #[test]
    fn gi_4_calls_from_several_threads_are_taken_one_at_a_time() {
        let threads: Vec<_> = (1..=8_u32)
            .map(|thread| {
                std::thread::spawn(move || {
                    let text = format!("{thread}*1000+{thread}");
                    let answer = evaluate(&input(&text));
                    (thread, answer)
                })
            })
            .collect();
        for thread in threads {
            let (number, answer) = thread
                .join()
                .unwrap_or_else(|_| panic!("a thread asking Giac panicked"));
            assert_eq!(answer, Ok((number * 1001).to_string().into_bytes()));
        }
    }

    /// The text that asks for the address of Giac's context is no input.
    ///
    /// Verifies: GI-5
    #[test]
    fn gi_5_the_context_s_address_cannot_be_asked() {
        assert!(Input::new("caseval contextptr").is_err());
    }

    /// The watchdog's time is set before the first evaluation, no input sets
    /// it again, and `caseval` still holds the time this module set.
    ///
    /// Verifies: GI-6
    #[test]
    fn gi_6_the_watchdog_is_out_of_reach_before_any_evaluation() {
        assert_eq!(evaluate(&input("0")), Ok(b"0".to_vec()));
        assert!(
            *CALLER
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        );
        // What the watchdog answers to its own question, asked again: the
        // time this module set, and no other.
        assert!(Input::new("timeout 1").is_err());
        let guard = CALLER
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(call(WATCHDOG), WATCHDOG_SET);
        drop(guard);
    }

    #[test]
    fn a_watchdog_not_set_as_asked_is_a_failure_with_what_caseval_said() {
        assert_eq!(watchdog_set(WATCHDOG_SET.to_vec()), Ok(()));
        assert_eq!(
            watchdog_set(b"Max eval time set to 15.0".to_vec()),
            Err(Failure::Watchdog(b"Max eval time set to 15.0".to_vec()))
        );
    }
}
