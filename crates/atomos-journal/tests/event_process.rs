// SPDX-License-Identifier: Apache-2.0

//! The process's listener of the build side's events, in a binary of its
//! own: set once for the process, it would hear the lines of every other
//! test of a binary that shared it.

use std::cell::RefCell;
use std::sync::{Arc, Mutex, PoisonError};

use atomos_journal::Priority;
use atomos_journal::entry::Entry;
use atomos_journal::event::{Here, Listener};
use atomos_journal::span::Span;

/// The message the test's lines are instances of.
static SAID: atomos_catalogue::Entry = atomos_catalogue::Entry {
    id: "said-by-the-process-listener-s-test",
    category: atomos_catalogue::Category::Build,
    kind: atomos_catalogue::Kind::Information,
    known: atomos_catalogue::Known::Operation,
    subject: None,
    title: "The process listener's test said a line",
    impact: None,
    explanation: atomos_catalogue::Explanation::Logged(&atomos_catalogue::journal::Logged {
        explanation: "A line the test of the process's listener says.",
        remedy: "Nothing.",
        finding: None,
    }),
    message_id: Some(atomos_catalogue::journal::MessageId::new(
        0x41e9_7d2a_0c53_4b86_a7f1_9d3e_62b8_05c4,
    )),
};

/// A listener that keeps each line's message and each span's name, by
/// whom it was told, at what it hears.
struct Keeping {
    whose: &'static str,
    hears: Priority,
    told: Arc<Mutex<Vec<String>>>,
}

impl Keeping {
    fn keep(&self, told: &str) {
        self.told
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(format!("{}: {told}", self.whose));
    }
}

impl Listener for Keeping {
    fn hears(&self) -> Priority {
        self.hears
    }

    fn said(&self, entry: &Entry<'_>, _: &'static str) {
        self.keep(entry.message);
    }

    fn begun(&self, span: &Span) {
        self.keep(&format!("begun {}", span.name()));
    }

    fn ended(&self, span: &Span) {
        self.keep(&format!("ended {}", span.name()));
    }
}

/// Verifies: REQ-OBSERVE-376. Technique: state-transition. Oracle:
/// specification -- what the first was told, and the second nothing. The
/// process's listener is set once and hears every thread that has none of
/// its own, at its priority; a second is refused and the first kept. The
/// transitions are none, the first, a second asked, with a line said on a
/// thread of no listener of its own before and after; then a thread torn
/// down whose value ends after its own listeners are gone, which the
/// process's listener hears at its priority and no quieter, however loud
/// the thread's listeners heard.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the journal's own test of the process's listener, which the command line's binding of its display alone sets in a program, and of a thread's own beside it as the thread is torn down (CONTRIBUTING.md §6b)"
)]
fn the_process_s_listener_is_set_once_and_hears_every_thread_of_none_of_its_own() {
    atomos_journal::event!(Error, &SAID, "before anybody listens");
    let told = Arc::new(Mutex::new(Vec::new()));
    let first = Arc::new(Keeping {
        whose: "first",
        hears: Priority::Info,
        told: Arc::clone(&told),
    });
    assert!(atomos_journal::event::listen(first));
    let second = Arc::new(Keeping {
        whose: "second",
        hears: Priority::Info,
        told: Arc::clone(&told),
    });
    assert!(!atomos_journal::event::listen(second), "set once");
    std::thread::spawn(|| {
        let _work = atomos_journal::span!(Info, "work");
        atomos_journal::event!(Info, &SAID, "on a thread of its own");
        atomos_journal::event!(Debug, "too quiet");
    })
    .join()
    .unwrap_or_else(|_| panic!("said"));
    assert_eq!(
        std::mem::take(&mut *told.lock().unwrap_or_else(PoisonError::into_inner)),
        [
            "first: begun work",
            "first: on a thread of its own",
            "first: ended work",
        ]
    );
    // A thread torn down: one of its two values ends while its listeners
    // are there, and one after they are gone, whichever order the thread
    // ends its values in.
    let own = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&own);
    std::thread::spawn(move || {
        let listener = || -> Arc<dyn Listener> {
            Arc::new(Keeping {
                whose: "own",
                hears: atomos_journal::event::EVERY,
                told: Arc::clone(&kept),
            })
        };
        BEFORE.with(|ending| ending.borrow_mut().0 = None);
        let listening = atomos_journal::event::listen_here(listener());
        BEFORE.with(|ending| ending.borrow_mut().0 = Some(listening));
        AFTER.with(|ending| {
            ending.borrow_mut().0 = Some(atomos_journal::event::listen_here(listener()));
        });
    })
    .join()
    .unwrap_or_else(|_| panic!("ended"));
    assert_eq!(
        *own.lock().unwrap_or_else(PoisonError::into_inner),
        ["own: as the thread ends", "own: quieter as the thread ends"],
        "the first value to end, by the thread's own listener"
    );
    assert_eq!(
        *told.lock().unwrap_or_else(PoisonError::into_inner),
        ["first: as the thread ends"],
        "the last, after the thread's listeners, by the process's at its priority"
    );
}

/// A value of a thread's own whose end says a line at the priority of
/// information and one of debugging, and gives up the listener of the
/// thread's it holds.
struct Ending(Option<Here>);

impl Drop for Ending {
    fn drop(&mut self) {
        atomos_journal::event!(Info, &SAID, "as the thread ends");
        atomos_journal::event!(Debug, "quieter as the thread ends");
        drop(self.0.take());
    }
}

std::thread_local! {
    /// An [`Ending`] made before the thread's listeners are.
    static BEFORE: RefCell<Ending> = const { RefCell::new(Ending(None)) };
    /// An [`Ending`] made after them.
    static AFTER: RefCell<Ending> = const { RefCell::new(Ending(None)) };
}
