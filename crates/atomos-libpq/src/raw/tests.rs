// SPDX-License-Identifier: Apache-2.0

//! The raw module's own tests, a file beside it: the preconditions its
//! calls hold that no test through the safe layer pins (PQ-1, PQ-4, PQ-6's
//! counts kept, PQ-10).

use std::ffi::{CString, c_void};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{
    Answer, Attribute, Connection, Flushed, Notices, RELEASE, conninfo, ffi, flushed,
    library_version, parsed, polling, receive, state, transaction,
};
use crate::answer::Status;
use crate::connection::{Polling, State, Transaction};

/// Verifies: PQ-1
///
/// Verifies: REQ-DATABASE-200. Technique: a worked example, the library
/// linked. Oracle: libpq's numbering of `PQlibVersion()` (PostgreSQL 17's
/// documentation, section 32.11) -- the libpq the tests link is of the
/// release the declarations are generated from, or newer, and of a major
/// release libpq has.
#[test]
fn the_library_linked_is_at_least_the_release_the_declarations_are_of() {
    let linked = library_version();
    assert!(linked >= RELEASE, "libpq {linked} is older than {RELEASE}");
    assert!(
        linked % 10_000 < 1_000,
        "{linked} is no release of libpq's numbering"
    );
}

/// Verifies: PQ-4
///
/// Verifies: REQ-DATABASE-200. Technique: error guessing -- the keywords'
/// and values' texts dropped as soon as the start returns. Oracle: libpq's
/// own message, which names the value it copied: a keyword libpq does not
/// know fails the start at once, naming it, after the text it was handed
/// is gone.
#[test]
fn a_start_s_keywords_and_values_are_libpq_s_own_once_it_returns() {
    let notices = Arc::new(Notices::new(Box::new(|_| {})));
    let started = {
        let keywords = [CString::from(c"nonsense_keyword")];
        let values = [CString::from(c"1")];
        Connection::start(&keywords, &values, notices)
    }
    .expect("allocated");
    let message = String::from_utf8(started.error_message()).expect("UTF-8");
    assert!(message.contains("nonsense_keyword"), "{message}");
}

/// Verifies: PQ-10
///
/// Technique: equivalence partitioning -- a string read and one refused.
/// Oracle: libpq's documentation of `PQconninfoParse()` (section 32.1): the
/// options of a string read, its keywords' values; the message of one
/// refused, freed once after it is copied (which AddressSanitizer would
/// see freed twice or never).
#[test]
fn the_options_parsed_and_the_message_of_a_refusal_are_copied_and_freed() {
    let given = conninfo(c"dbname=items").expect("read");
    assert_eq!(given, vec![(b"dbname".to_vec(), b"items".to_vec())]);
    let refused = conninfo(c"dbname").expect_err("refused");
    assert!(
        String::from_utf8_lossy(&refused).contains("dbname"),
        "{}",
        String::from_utf8_lossy(&refused)
    );
}

/// Verifies: PQ-6
///
/// Verifies: REQ-DATABASE-201. Technique: state transition -- a result
/// made, its columns set, a row added, another, and places past them.
/// Oracle: libpq's documentation of `PQsetvalue()` (section 32.12) -- a
/// row one past the last adds it, one further is refused -- and of
/// `PQntuples()` and `PQnfields()` (section 32.3.2): the counts a value's
/// read is checked against, kept from the result's last change, grow with
/// each row and column set, so a row added is read and none past it.
#[test]
fn a_result_s_counts_kept_follow_every_change() {
    let mut answer = Answer::made(Status::TuplesOk).expect("made");
    assert_eq!((answer.rows(), answer.columns()), (0, 0));
    let column = |name: &str| Attribute {
        name: CString::new(name).expect("no NUL"),
        kind: 25,
        binary: false,
    };
    assert!(answer.set_attributes(&[column("a"), column("b")]));
    assert_eq!((answer.rows(), answer.columns()), (0, 2));
    assert!(!answer.set_value(1, 0, Some(b"x")));
    assert!(answer.set_value(0, 1, Some(b"x")));
    assert_eq!((answer.rows(), answer.columns()), (1, 2));
    assert_eq!(answer.value(0, 1), Some(Some(&b"x"[..])));
    assert!(answer.set_value(1, 0, None));
    assert_eq!((answer.rows(), answer.columns()), (2, 2));
    assert_eq!(answer.value(1, 0), Some(None));
    assert_eq!((answer.value(2, 0), answer.value(0, 2)), (None, None));
}

/// Verifies: REQ-DATABASE-210. Technique: equivalence partitioning -- each
/// value libpq's headers give `PQstatus()`, `PQconnectPoll()`,
/// `PQtransactionStatus()` and `PQflush()`, and one past them. Oracle:
/// `libpq-fe.h` and libpq's documentation (sections 32.1, 32.2 and 32.4)
/// -- a connection is made or failed, every other state is a start under
/// way; `PGRES_POLLING_ACTIVE` is unused, read as a wait to write; a
/// transaction's state libpq does not name is unknown; `PQflush()` answers
/// 0 where all is sent, 1 where some is left, and -1 where it failed.
#[test]
fn each_code_libpq_answers_is_read_as_the_state_it_names() {
    assert_eq!(state(ffi::CONNECTION_OK), State::Connected);
    assert_eq!(state(ffi::CONNECTION_BAD), State::Failed);
    for starting in ffi::CONNECTION_STARTED..=ffi::CONNECTION_ALLOCATED {
        assert_eq!(state(starting), State::Starting, "{starting}");
    }
    for (polled, read) in [
        (ffi::PGRES_POLLING_FAILED, Polling::Failed),
        (ffi::PGRES_POLLING_READING, Polling::Reading),
        (ffi::PGRES_POLLING_WRITING, Polling::Writing),
        (ffi::PGRES_POLLING_OK, Polling::Connected),
        (ffi::PGRES_POLLING_ACTIVE, Polling::Writing),
        (ffi::PGRES_POLLING_ACTIVE + 1, Polling::Failed),
    ] {
        assert_eq!(polling(polled), read, "{polled}");
    }
    for (status, read) in [
        (ffi::PQTRANS_IDLE, Transaction::Idle),
        (ffi::PQTRANS_ACTIVE, Transaction::Active),
        (ffi::PQTRANS_INTRANS, Transaction::Open),
        (ffi::PQTRANS_INERROR, Transaction::Failed),
        (ffi::PQTRANS_UNKNOWN, Transaction::Unknown),
        (ffi::PQTRANS_UNKNOWN + 1, Transaction::Unknown),
    ] {
        assert_eq!(transaction(status), read, "{status}");
    }
    for (answered, read) in [
        (0, Flushed::Sent),
        (1, Flushed::Waiting),
        (-1, Flushed::Failed),
    ] {
        assert_eq!(flushed(answered), read, "{answered}");
    }
}

/// Verifies: PQ-8
///
/// Technique: a worked example. Oracle: the type's own documentation -- a
/// connection's notices are shown by the panic they hold, never by their
/// receiver, which is the caller's code.
#[test]
fn a_connection_s_notices_are_shown_by_the_panic_they_hold() {
    let shown = format!("{:?}", Notices::new(Box::new(|_| {})));
    assert!(
        shown.starts_with("Notices { caught: ") && shown.ends_with(", .. }"),
        "{shown}"
    );
}

/// Verifies: PQ-10
///
/// Technique: a worked example. Oracle: the handle's own documentation --
/// the pointer of the array `PQconninfoParse()` answered is its owner's,
/// and the one the owner lends names the same array.
#[test]
fn an_options_array_s_owner_and_its_loan_name_the_one_array() {
    let options = parsed(c"dbname=items").expect("read");
    assert_eq!(options.as_ptr(), options.borrowed().as_ptr());
}

/// Verifies: PQ-8
///
/// Technique: error guessing -- the notice receiver called with no result,
/// which libpq never does. Oracle: the receiver's own guard (PQ-8) -- what
/// libpq hands it is read only where it is a result, and no result is
/// handed to no one.
#[test]
fn a_notice_of_no_result_is_handed_to_no_receiver() {
    let heard = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&heard);
    let notices = Arc::new(Notices::new(Box::new(move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
    })));
    let argument = Arc::as_ptr(&notices).cast_mut().cast::<c_void>();
    // SAFETY: PQ-8: the argument is the `Notices` the test holds live for
    // the call, and the result none, which the receiver reads nothing of.
    unsafe { receive(argument, ptr::null()) };
    assert_eq!(heard.load(Ordering::SeqCst), 0);
    assert!(!notices.caught.holds());
}
