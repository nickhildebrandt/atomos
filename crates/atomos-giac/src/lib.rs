// SPDX-License-Identifier: GPL-3.0-or-later

//! Giac, the computer algebra system of Bernard Parisse and Renee De
//! Graeve (Universite Grenoble Alpes), Debian's library behind a safe
//! interface: the symbolic mathematics -- derivatives, antiderivatives,
//! limits, series, equations solved, factorisations -- of the Calculator of
//! the atomos Desktop (decision 0204).
//!
//! The library is linked, never built: `libgiac.so.0` of Debian's
//! `libgiac0t64`, so that Debian's security updates reach it, and no C++ is
//! compiled and no build script runs. It is the fifth crate CONTRIBUTING §3
//! lets say `unsafe`: its one foreign call, Giac's C function `caseval`, is
//! in the `raw` module, under the preconditions that module names (GI-1 to
//! GI-6) and its tests hold.
//!
//! **Giac runs in a helper process alone, never in a program a person
//! works in** (decision 0204). Its language reaches the file system --
//! `rm` deletes a directory's tree, `read` reads and evaluates a file and
//! `read(n)` dereferences any address -- loads a shared object (`insmod`),
//! and its watchdog corrupts the process it cancels in. The helper that
//! links this crate confines itself before its first evaluation, and its
//! parent ends it at a deadline; the texts it is handed are printed by the
//! Calculator's model from its own tree and an allow-list of commands,
//! never a person's text. And an [`Input`] holds only a small grammar of
//! mathematics over an allow-list of words ([`WORDS`]): no word that reaches
//! the file system, memory or the process, no assignment, none of
//! `caseval`'s own commands, so that no safe caller of
//! this crate reaches them either.
//!
//! One [`Giac`] at a time in a process: Giac's context, its settings and
//! its answer are the process's own, not a value's. A session is used from
//! the thread that opened it:
//!
//! ```compile_fail
//! fn sent<T: Send>(_: T) {}
//! sent(atomos_giac::Giac::open());
//! ```
//!
//! ```
//! use atomos_giac::{Giac, Input};
//!
//! let mut giac = Giac::open()?;
//! let derivative = giac.evaluate(&Input::new("diff(v0^3*exp(-v0),v0)")?)?;
//! assert_eq!(derivative, "3*v0^2*exp(-v0)-v0^3*exp(-v0)");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![deny(unsafe_code)]

mod input;
mod raw;

use std::ffi::CStr;
use std::marker::PhantomData;
// The seat's atomic is loom's where its model runs (CONTRIBUTING §7a
// rule 13), the standard library's everywhere else.
#[cfg(not(all(test, loom)))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

#[cfg(all(test, loom))]
use loom::sync::atomic::AtomicBool;

pub use input::{DEEPEST_INPUT, EQUATION_WORDS, Input, LONGEST_INPUT, Refusal, WORDS};

/// The settings a session is opened with, and what Giac answers each with,
/// measured on Debian's 1.9.0.93 (decision 0204):
///
/// - `shell off`: Giac's console's own output is not drawn;
/// - `with_sqrt(0)`: a polynomial is factored over the rationals, as a
///   school and a university teach it, not over the square roots Giac
///   adjoins by default (`factor(x^2-2)` stays `x^2-2`, and `x^60-1`
///   factors into twelve rational factors, not fourteen over Q(sqrt 5));
/// - `threads(1)`: no evaluation starts threads of its own beside
///   `caseval`'s one, so that the helper's processes and its system calls
///   stay few and its answers do not depend on the machine's cores (Giac
///   takes as many as the machine has);
/// - `angle_radian(1)`: angles in radians, as the printer writes them,
///   set anew, since a session opened earlier in the process may have
///   left degrees (an [`Input`] may set the unit, and the unit is the
///   process's, not the session's).
///
/// Giac's `restart`, which would also forget what earlier sessions
/// defined, is not sent: it sets `with_sqrt` and `threads` back to Giac's
/// defaults, and an [`Input`] cannot define a name, so that nothing but
/// these settings outlives a session.
const SETTINGS: [(&CStr, &str); 4] = [
    (c"shell off", "shell off"),
    (c"with_sqrt(0)", "0"),
    (c"threads(1)", "1"),
    (c"angle_radian(1)", "1"),
];

/// The place of the one [`Giac`] open in this process.
#[cfg(not(all(test, loom)))]
static OPEN: Seat = Seat(AtomicBool::new(false));
#[cfg(all(test, loom))]
loom::lazy_static! {
    static ref OPEN: Seat = Seat(AtomicBool::new(false));
}

/// A place one session holds at a time: whether it is held.
///
/// Taking it acquires and giving it back releases, so that whatever a
/// session did to Giac's context, which is the process's, happens before
/// whatever the next session does with it, on whichever thread it opens.
#[derive(Debug)]
struct Seat(AtomicBool);

impl Seat {
    /// Takes the seat: whether it was free.
    fn take(&self) -> bool {
        // Ordering: AcqRel -- the flag is a lock on Giac's process-wide context: the Acquire
        // pairs with the Release store in `leave`, so what the session before wrote to that
        // context, on whichever thread, happens before this session uses it.
        !self.0.swap(true, Ordering::AcqRel)
    }

    /// Gives the seat back, what its holder did published with it.
    fn leave(&self) {
        // Ordering: Release -- pairs with the Acquire of the swap in `take`: it publishes
        // what this session wrote to Giac's process-wide context to the next session.
        self.0.store(false, Ordering::Release);
    }
}

atomos_error::error! {
    /// Why Giac gave no answer.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A [`Giac`] is open in this process already.
        #[error(
            "Giac is open in this process already: its context is the process's, one session at a time"
        )]
        Open,
        /// Giac answered a setting other than as measured.
        #[error("Giac answered its setting {setting:?} with {answer:?}, not {expected:?}")]
        Setting {
            /// The setting.
            setting: &'static str,
            /// What Giac answered.
            answer: String,
            /// What it answers on Debian's 1.9.0.93.
            expected: &'static str,
        },
        /// Giac's watchdog could not be set out of reach, so nothing is
        /// evaluated.
        #[error("Giac answered the setting of its watchdog with {answer:?}, so nothing is evaluated")]
        Watchdog {
            /// What Giac answered.
            answer: String,
        },
        /// Giac reported an error of the evaluation (its answers that begin
        /// `GIAC_ERROR:`).
        #[error("Giac could not evaluate it: {message}")]
        Evaluation {
            /// Giac's message, as it wrote it.
            message: String,
        },
        /// Giac's own time ran out, or its evaluating thread was not joined.
        #[error("Giac's evaluation ended without an answer: {said}")]
        Ended {
            /// What Giac said.
            said: String,
        },
        /// Giac's answer is not UTF-8.
        #[error("Giac answered {length} bytes that are not UTF-8")]
        NotText {
            /// The answer's length in bytes.
            length: usize,
        },
    }
}

/// What Giac says in place of an answer where its evaluation ended
/// without one: its own time ran out (`gen.cc`, line 16829), or the thread
/// that evaluated could not be joined (line 16809).
const ENDINGS: [&str; 2] = ["Timeout", "Thread join error"];

/// The beginning of an answer that is an error of the evaluation.
const ERROR_PREFIX: &str = "GIAC_ERROR: ";

/// The session of Giac in this process: open once at a time, used from the
/// thread that opened it.
#[derive(Debug)]
pub struct Giac {
    /// Neither `Send` nor `Sync`: a session belongs to the thread that
    /// opened it.
    thread: PhantomData<*const ()>,
}

impl Giac {
    /// Opens the session: Giac's watchdog set out of reach and its
    /// settings made, each answered as measured.
    ///
    /// # Errors
    ///
    /// A session is open already ([`Error::Open`]), or Giac answered its
    /// watchdog or a setting other than as measured.
    pub fn open() -> Result<Self, Error> {
        if !OPEN.take() {
            return Err(Error::Open);
        }
        let giac = Self {
            thread: PhantomData,
        };
        for (setting, expected) in SETTINGS {
            let answer = text(raw::evaluate(&Input::setting(setting)))?;
            settled(setting, answer, expected)?;
        }
        Ok(giac)
    }

    /// Giac's answer to an input: the result as Giac prints it.
    ///
    /// Giac answers a text it cannot parse with `undef` and a line on the
    /// standard error, which a printer of correct texts never meets; an
    /// undefined result is `undef` too.
    ///
    /// # Errors
    ///
    /// Giac reported an error of the evaluation, ended it without an
    /// answer, or answered what is not UTF-8.
    pub fn evaluate(&mut self, input: &Input) -> Result<String, Error> {
        answer(text(raw::evaluate(input))?)
    }
}

impl Drop for Giac {
    fn drop(&mut self) {
        OPEN.leave();
    }
}

/// Whether Giac answered a setting as measured.
fn settled(setting: &'static CStr, answer: String, expected: &'static str) -> Result<(), Error> {
    if answer == expected {
        Ok(())
    } else {
        Err(Error::Setting {
            setting: setting.to_str().unwrap_or_default(),
            answer,
            expected,
        })
    }
}

/// Giac's bytes as a text.
fn text(said: Result<Vec<u8>, raw::Failure>) -> Result<String, Error> {
    match said {
        Ok(bytes) => String::from_utf8(bytes).map_err(|error| Error::NotText {
            length: error.as_bytes().len(),
        }),
        Err(raw::Failure::Watchdog(bytes)) => Err(Error::Watchdog {
            answer: String::from_utf8_lossy(&bytes).into_owned(),
        }),
    }
}

/// An answer as a result, or as the error it reports.
fn answer(said: String) -> Result<String, Error> {
    if let Some(message) = said.strip_prefix(ERROR_PREFIX) {
        return Err(Error::Evaluation {
            message: message.trim_end().to_owned(),
        });
    }
    if ENDINGS.contains(&said.as_str()) {
        return Err(Error::Ended { said });
    }
    Ok(said)
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use super::{Error, Giac, answer, raw, settled, text};
    use crate::input::{Input, Refusal};

    /// Held by every test whose answers depend on what Giac's process
    /// keeps -- its definitions, its settings, an open session -- so that
    /// none changes it under another.
    static PROCESS: Mutex<()> = Mutex::new(());

    /// The process's Giac, held.
    fn process() -> MutexGuard<'static, ()> {
        PROCESS.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What Giac answers a text no caller may write.
    fn asked_directly(text: &'static CStr) -> Vec<u8> {
        let Ok(answer) = raw::evaluate(&Input::setting(text)) else {
            panic!("Giac's watchdog could not be set before {text:?}");
        };
        answer
    }

    #[test]
    fn a_session_opens_with_its_settings_made() {
        let _process = process();
        let giac = Giac::open().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for (setting, value) in [
            (c"with_sqrt()", "0"),
            (c"threads()", "1"),
            // What the printer relies on, unchanged from Giac's defaults:
            // angles in radians, exact arithmetic, real solutions.
            (c"angle_radian()", "1"),
            (c"approx_mode()", "0"),
            (c"complex_mode()", "0"),
        ] {
            assert_eq!(asked_directly(setting), value.as_bytes(), "{setting:?}");
        }
        drop(giac);
    }

    #[test]
    fn an_equation_at_the_top_assigns_and_persists_in_the_process() {
        // Why an `Input` refuses an `=` but in the arguments of solve and
        // series: Giac takes one at the top as an assignment, which every
        // later evaluation sees -- in brackets too, which its tree holds
        // no node for, and in brackets left open, which its parser closes.
        let _process = process();
        for (assigning, position) in [(c"v99=3", 3), (c"(v99=3)", 4), (c"(v99=3", 4)] {
            assert_eq!(asked_directly(assigning), b"3", "{assigning:?}");
            assert_eq!(asked_directly(c"v99+1"), b"4", "{assigning:?}");
            assert_eq!(asked_directly(c"purge(v99)"), b"3");
            assert_eq!(asked_directly(c"v99+1"), b"v99+1");
            let text = assigning.to_str().unwrap_or_default();
            assert!(
                matches!(
                    Input::new(text),
                    Err(Refusal::Assignment { position: at }) if at == position
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn an_equation_in_the_arguments_of_solve_or_series_assigns_nothing() {
        let _process = process();
        let mut giac =
            Giac::open().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut asked = |text: &str| {
            let input =
                Input::new(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            giac.evaluate(&input)
        };
        for (text, answered) in [
            ("solve(v98=3,v98)", "[3]"),
            (
                "series(sin(v98),v98=0,3)",
                "v98-1/6*v98^3+v98^4*order_size(v98)",
            ),
        ] {
            assert_eq!(asked(text), Ok(answered.to_owned()), "{text}");
            assert_eq!(asked("v98+1"), Ok("v98+1".to_owned()), "{text}");
        }
    }

    /// Requirement: Giac computes with one thread, as this crate states,
    /// and nothing a caller can write changes it -- what keeps Giac
    /// 2.1.0-7's Groebner bases from their memory budget and their NUMA
    /// placement, and with them from every read of `/proc` and `/sys`
    /// and the write to `/proc/self/clear_refs` (its `cocoa.cc:23804`,
    /// `:23818` and `:23862`, each behind more threads than one), so that
    /// the test goes red where either changes (the coordinator's ruling of
    /// 2026-12-31 on giac's -1 to -7). Technique: every word an [`Input`]
    /// may use, called with 4 in a session; the word `threads` itself.
    /// Oracle: Giac's own `threads()`, the number it computes with.
    #[test]
    fn giac_computes_with_one_thread_and_no_input_sets_another() {
        let _process = process();
        assert!(
            super::SETTINGS.contains(&(c"threads(1)", "1")),
            "the crate states one thread"
        );
        assert!(matches!(
            Input::new("threads(4)"),
            Err(Refusal::Name { name }) if name == "threads"
        ));
        let mut giac =
            Giac::open().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for word in crate::WORDS {
            let text = format!("{word}(4)");
            if let Ok(input) = Input::new(&text) {
                let _ = giac.evaluate(&input);
            }
            assert_eq!(asked_directly(c"threads()"), b"1", "after {text}");
        }
        drop(giac);
    }

    #[test]
    fn a_session_opened_again_has_its_angles_in_radians() {
        let _process = process();
        let mut giac =
            Giac::open().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let degrees = Input::new("angle_radian(0)")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(giac.evaluate(&degrees), Ok("0".to_owned()));
        drop(giac);
        assert_eq!(
            asked_directly(c"angle_radian()"),
            b"0",
            "the process kept degrees"
        );
        let giac = Giac::open().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(asked_directly(c"angle_radian()"), b"1");
        drop(giac);
    }

    #[test]
    fn a_setting_answered_otherwise_than_measured_is_an_error() {
        assert_eq!(settled(c"threads(1)", "1".to_owned(), "1"), Ok(()));
        assert_eq!(
            settled(c"with_sqrt(0)", "1".to_owned(), "0"),
            Err(Error::Setting {
                setting: "with_sqrt(0)",
                answer: "1".to_owned(),
                expected: "0"
            })
        );
    }

    #[test]
    fn an_answer_is_a_result_unless_giac_says_it_failed() {
        assert_eq!(answer("x+1".to_owned()), Ok("x+1".to_owned()));
        assert_eq!(answer("undef".to_owned()), Ok("undef".to_owned()));
        assert_eq!(
            answer("GIAC_ERROR: diff(seq[]) \n Error: Bad Argument Value\n".to_owned()),
            Err(Error::Evaluation {
                message: "diff(seq[]) \n Error: Bad Argument Value".to_owned()
            })
        );
        for said in ["Timeout", "Thread join error"] {
            assert_eq!(
                answer(said.to_owned()),
                Err(Error::Ended {
                    said: said.to_owned()
                })
            );
        }
    }

    #[test]
    fn bytes_that_are_no_text_are_refused_and_a_watchdog_refusal_is_said() {
        assert_eq!(text(Ok(b"2".to_vec())), Ok("2".to_owned()));
        assert_eq!(
            text(Ok(vec![b'2', 0xff, 0xfe])),
            Err(Error::NotText { length: 3 })
        );
        assert_eq!(
            text(Err(raw::Failure::Watchdog(
                b"Max eval time set to 15.0".to_vec()
            ))),
            Err(Error::Watchdog {
                answer: "Max eval time set to 15.0".to_owned()
            })
        );
    }

    #[test]
    fn every_error_says_what_happened() {
        assert_eq!(
            Error::Open.to_string(),
            "Giac is open in this process already: its context is the process's, one session at a time"
        );
        assert_eq!(
            Error::Setting {
                setting: "with_sqrt(0)",
                answer: "1".to_owned(),
                expected: "0"
            }
            .to_string(),
            "Giac answered its setting \"with_sqrt(0)\" with \"1\", not \"0\""
        );
        assert_eq!(
            Error::Watchdog {
                answer: "no".to_owned()
            }
            .to_string(),
            "Giac answered the setting of its watchdog with \"no\", so nothing is evaluated"
        );
        assert_eq!(
            Error::Evaluation {
                message: "Bad Argument Value".to_owned()
            }
            .to_string(),
            "Giac could not evaluate it: Bad Argument Value"
        );
        assert_eq!(
            Error::Ended {
                said: "Timeout".to_owned()
            }
            .to_string(),
            "Giac's evaluation ended without an answer: Timeout"
        );
        assert_eq!(
            Error::NotText { length: 3 }.to_string(),
            "Giac answered 3 bytes that are not UTF-8"
        );
    }

    /// The seat of a session under every interleaving loom explores of two
    /// threads that each open a session, change Giac's context and close
    /// it (CONTRIBUTING §7a rule 13): compiled with `--cfg loom` alone, and
    /// run by the `loom` jobs of the `affected` and `mechanism` stages.
    #[cfg(loom)]
    mod interleavings {
        use loom::sync::Arc;
        use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use super::super::Seat;

        /// A place one session holds at a time, as the model takes it.
        trait Place: Send + Sync + 'static {
            /// A free place.
            fn free() -> Self;
            /// Takes the place: whether it was free.
            fn take(&self) -> bool;
            /// Gives the place back.
            fn leave(&self);
        }

        impl Place for Seat {
            fn free() -> Self {
                Self(AtomicBool::new(false))
            }

            fn take(&self) -> bool {
                Seat::take(self)
            }

            fn leave(&self) {
                Seat::leave(self);
            }
        }

        /// The seat with its giving back weakened to `Relaxed`, the planted
        /// reordering: what a session did is no longer published with it.
        struct Planted(AtomicBool);

        impl Place for Planted {
            fn free() -> Self {
                Self(AtomicBool::new(false))
            }

            fn take(&self) -> bool {
                // Ordering: AcqRel -- the seat's own taking, as `Seat::take` has it.
                !self.0.swap(true, Ordering::AcqRel)
            }

            fn leave(&self) {
                // Ordering: Relaxed -- the planted weakening the model is to catch: it
                // publishes nothing of what the session did.
                self.0.store(false, Ordering::Relaxed);
            }
        }

        /// Two threads, each a session that holds `P` while it reads
        /// Giac's context and writes it changed: no two sessions hold it at
        /// once, and none loses a change another made. The context and the
        /// count of holders are relaxed, as plain memory is, so that the
        /// place's own orderings alone order them.
        fn two_sessions<P: Place>() {
            loom::model(|| {
                let seat = Arc::new(P::free());
                let context = Arc::new(AtomicUsize::new(0));
                let holders = Arc::new(AtomicUsize::new(0));
                let sessions: Vec<_> = (0..2)
                    .map(|_| {
                        let seat = Arc::clone(&seat);
                        let context = Arc::clone(&context);
                        let holders = Arc::clone(&holders);
                        loom::thread::spawn(move || {
                            if !seat.take() {
                                return 0;
                            }
                            // Ordering: Relaxed -- plain memory, as the model has it: the
                            // place's own orderings alone are to order it.
                            let others = holders.fetch_add(1, Ordering::Relaxed);
                            assert_eq!(others, 0, "two sessions hold Giac at once");
                            // Ordering: Relaxed -- plain memory, as above.
                            let seen = context.load(Ordering::Relaxed);
                            context.store(seen + 1, Ordering::Relaxed);
                            holders.fetch_sub(1, Ordering::Relaxed);
                            seat.leave();
                            1
                        })
                    })
                    .collect();
                let opened: usize = sessions
                    .into_iter()
                    .map(|session| {
                        session
                            .join()
                            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                    })
                    .sum();
                // Ordering: Relaxed -- read after every session is joined, which orders it.
                assert_eq!(
                    context.load(Ordering::Relaxed),
                    opened,
                    "a session lost the change of the one before it"
                );
            });
        }

        /// Verifies: REQ-DEP-245. Technique: exhaustive. Oracle: invariant.
        #[test]
        fn two_sessions_never_hold_giac_at_once_and_each_sees_the_last_s_changes() {
            two_sessions::<Seat>();
        }

        /// Verifies: REQ-DEP-245. Technique: fault-injection. Oracle: invariant.
        #[test]
        fn a_seat_given_back_relaxed_is_found_losing_a_session_s_change() {
            let Err(panic) = std::panic::catch_unwind(two_sessions::<Planted>) else {
                panic!("the model passed a seat given back without its release");
            };
            let said = panic.downcast_ref::<String>().map_or("", String::as_str);
            assert!(
                said.contains("lost the change of the one before it"),
                "the model failed otherwise: {said}"
            );
        }
    }
}
