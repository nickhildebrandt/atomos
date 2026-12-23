// SPDX-License-Identifier: Apache-2.0

//! The generation a request carries: a ticket is current until its
//! document advances, and stale from then on (REQ-PDF-6).

use atomos_budget::{Cancellation, Cancelled, Stop};

/// Verifies: REQ-PDF-6. Technique: state transition (initial state: no advance). Oracle: specification (a ticket of the current generation is current).
#[test]
fn a_ticket_of_a_new_document_is_current() {
    let cancellation = Cancellation::new();
    let ticket = cancellation.ticket();
    assert_eq!(ticket.generation(), 0);
    assert_eq!(ticket.check(), Ok(()));
    assert_eq!(Cancellation::default().ticket().generation(), 0);
}

/// Verifies: REQ-PDF-6. Technique: state transition (current to stale, by one advance). Oracle: specification (an advance stales every ticket taken before it).
#[test]
fn one_advance_stales_every_earlier_ticket() {
    let cancellation = Cancellation::new();
    let first = cancellation.ticket();
    let copy = first.clone();
    assert_eq!(cancellation.advance(), 1);
    let stale = Err(Cancelled {
        generation: 0,
        current: 1,
    });
    assert_eq!(first.check(), stale);
    assert_eq!(copy.check(), stale);
    assert_eq!(first.generation(), 0);
}

/// Verifies: REQ-PDF-6. Technique: state transition (stale to stale, by a second advance; current to stale for a ticket taken between). Oracle: specification (the refusal names the ticket's generation and the document's).
#[test]
fn two_advances_stale_the_tickets_of_both_earlier_generations() {
    let cancellation = Cancellation::new();
    let first = cancellation.ticket();
    assert_eq!(cancellation.advance(), 1);
    let second = cancellation.ticket();
    assert_eq!(second.generation(), 1);
    assert_eq!(second.check(), Ok(()));
    assert_eq!(cancellation.advance(), 2);
    assert_eq!(
        first.check(),
        Err(Cancelled {
            generation: 0,
            current: 2,
        })
    );
    assert_eq!(
        second.check(),
        Err(Cancelled {
            generation: 1,
            current: 2,
        })
    );
}

/// Verifies: REQ-PDF-6. Technique: state transition (a ticket taken after an advance). Oracle: specification (a ticket of the generation current when it was taken is current).
#[test]
fn a_ticket_taken_after_an_advance_is_current() {
    let cancellation = Cancellation::new();
    assert_eq!(cancellation.advance(), 1);
    let ticket = cancellation.ticket();
    assert_eq!(ticket.generation(), 1);
    assert_eq!(ticket.check(), Ok(()));
}

/// Verifies: REQ-PDF-6. Technique: equivalence partitioning. Oracle: specification (clones of a document's cancellation share one generation).
#[test]
fn clones_of_a_cancellation_share_one_generation() {
    let cancellation = Cancellation::new();
    let ticket = cancellation.ticket();
    let clone = cancellation.clone();
    assert_eq!(clone.advance(), 1);
    assert_eq!(
        ticket.check().map_err(Stop::from),
        Err(Stop::Cancelled(Cancelled {
            generation: 0,
            current: 1,
        }))
    );
    assert_eq!(cancellation.ticket().generation(), 1);
}
