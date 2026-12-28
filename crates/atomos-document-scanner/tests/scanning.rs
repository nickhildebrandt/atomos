// SPDX-License-Identifier: GPL-3.0-or-later

//! What a worker of the window comes to (`src/scanning.rs`): its answer
//! as it gave it, and a panic of its raised again on the thread that
//! awaits it, with its own payload, rather than taken as no answer.

use std::panic;

use atomos_document_scanner::scanning;

#[test]
fn a_worker_s_answer_is_taken_as_it_gave_it() {
    assert_eq!(scanning::joined::<u32>(Ok(7)), 7);
}

#[test]
fn a_worker_s_panic_is_raised_again_with_its_payload() {
    let raised = panic::catch_unwind(|| {
        scanning::joined::<u32>(Err(Box::new("the worker's fault")));
    });
    let payload = raised
        .err()
        .unwrap_or_else(|| panic!("the panic is raised again"));
    assert_eq!(
        payload.downcast_ref::<&str>().copied(),
        Some("the worker's fault")
    );
}
