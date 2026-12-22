// SPDX-License-Identifier: GPL-3.0-or-later

//! Every error of the client said as a heading and what to do, from the
//! model's messages -- and a scan the person stopped, which is no failure.

use atomos_document_scanner_model::advice::{self, Advice};
use atomos_document_scanner_model::scanner::Refusal;
use atomos_gettext::Message;
use atomos_scanner_interface::reply;
use atomos_scanner_interface::service;

/// The heading and advice of `advice`, as messages.
fn said(advice: &Advice) -> (Message, Message) {
    (advice.heading.message, advice.advice.message)
}

#[test]
fn every_error_of_the_client_says_what_to_do() {
    let refused = |refusal| service::Error::Answer(reply::Error::Refused(refusal));
    for (error, expected) in [
        (
            service::Error::Socket(std::io::ErrorKind::NotFound.into()),
            (advice::UNABLE_TO_CONNECT, advice::SERVICE_MISSING),
        ),
        (
            service::Error::Connection(atomos_varlink::connection::Error::Ended),
            (advice::ERROR_COMMUNICATING, advice::SERVICE_FAILED),
        ),
        (
            service::Error::OutOfOrder,
            (advice::ERROR_COMMUNICATING, advice::SERVICE_FAILED),
        ),
        (
            service::Error::Answer(reply::Error::Malformed { field: "page" }),
            (advice::ERROR_COMMUNICATING, advice::SERVICE_FAILED),
        ),
        (
            refused(Refusal::Unreachable),
            (advice::UNABLE_TO_CONNECT, advice::UNREACHABLE),
        ),
        (
            service::Error::Page(std::io::ErrorKind::BrokenPipe.into()),
            (advice::FAILED_TO_SCAN, advice::PAGE_LOST),
        ),
        (
            service::Error::TooLong { limit: 1 },
            (advice::FAILED_TO_SCAN, advice::PAGE_LOST),
        ),
        (
            service::Error::Truncated { read: 1, said: 2 },
            (advice::FAILED_TO_SCAN, advice::PAGE_LOST),
        ),
    ] {
        let advice = error.advice().expect("advice");
        assert_eq!(said(&advice), expected, "{}", atomos_error::said(&error));
    }
    assert_eq!(refused(Refusal::Cancelled).advice(), None);
}
