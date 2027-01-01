// SPDX-License-Identifier: GPL-3.0-or-later

//! What a worker of the window comes to (`src/scanning.rs`): its answer
//! as it gave it, and a panic of its answered as an error that says what
//! the panic said -- never raised again on the thread that awaits it,
//! where GLib's dispatch would end the app with the pages scanned
//! (the desktop's rulebook, R12.2; archreview-r45 P-4).

use atomos_document_scanner::scanning::{self, Panicked};

/// Verifies: R12.2. (the desktop's rulebook).
/// Technique: equivalence partitioning -- an answer.
/// Oracle: specification -- the answer as the worker gave it.
#[test]
fn a_worker_s_answer_is_taken_as_it_gave_it() {
    assert_eq!(scanning::joined::<u32>(Ok(7)), Ok(7));
}

/// Verifies: R12.2. (the desktop's rulebook).
/// Technique: equivalence partitioning -- each payload a panic carries:
/// a literal, a formatted message, a value of another type. Oracle:
/// specification -- an error saying the panic's message; this thread
/// goes on.
#[test]
fn a_worker_s_panic_is_answered_as_an_error_saying_it() {
    let said = |payload: Box<dyn std::any::Any + Send>| scanning::joined::<u32>(Err(payload));
    assert_eq!(
        said(Box::new("the page writer broke")),
        Err(Panicked {
            said: "the page writer broke".to_owned()
        })
    );
    assert_eq!(
        said(Box::new(format!("page {} broke", 3))),
        Err(Panicked {
            said: "page 3 broke".to_owned()
        })
    );
    assert_eq!(
        said(Box::new(7_u8)),
        Err(Panicked {
            said: "a panic without a message".to_owned()
        })
    );
}

/// Verifies: R12.2. (the desktop's rulebook), end to end: work on GIO's
/// pool that panics, awaited on a main context, answers the error and
/// the context's thread lives on. Technique: state transition -- a
/// worker's panic crossing to the awaiting thread. Oracle: specification.
#[test]
fn a_worker_that_panics_on_gio_s_pool_leaves_the_awaiting_thread_alive() {
    let context = glib::MainContext::new();
    let answered = context.block_on(async {
        scanning::joined(gio::spawn_blocking(|| -> u32 { panic!("the page writer broke") }).await)
    });
    assert_eq!(
        answered.map_err(|panicked| panicked.to_string()),
        Err("a worker of the window panicked: the page writer broke".to_owned())
    );
}
