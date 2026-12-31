// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-access, the library every mediator of access --
//! an authority's check, a consent's answer, an admission's refusal --
//! records its decisions by (decision 0297). It is no program of its own:
//! its entries are said by the mediator that links it, which their
//! `SYSLOG_IDENTIFIER` and `_SYSTEMD_UNIT` name.

use super::declaration::messages;

messages! {
    /// A mediator decided a request for access and recorded it (decision 0297
    /// point 6): every access record of `atomos-access`, whichever mediator
    /// wrote it.
    ACCESS_DECISION = {
        id: "access-decision",
        message_id: 0xd9f7_be5b_06ff_4e81_94f5_934c_ed7b_67e3,
        kind: Operational,
        category: Security,
        title: "A request for access decided",
        explanation: "A mediator of atomos -- the authority, a consent, an \
                      admission -- decided whether a subject may do something \
                      with an object, and recorded its decision here. \
                      ATOMOS_ACCESS_SUBJECT names who asked, ATOMOS_ACCESS_OBJECT \
                      what for and ATOMOS_ACCESS_VERB to do what; \
                      ATOMOS_ACCESS_VERDICT is the answer (allow, once, ask or \
                      refuse), ATOMOS_ACCESS_SOURCE where it came from, and \
                      ATOMOS_ACCESS_PRESENT whether the person was present; \
                      where the subject is a program of the machine's, \
                      ATOMOS_ACCESS_PROGRAM names it by its unit. An entry \
                      counts as a record only where a mediator's system unit \
                      wrote it, as journald's own fields say.",
        remedy: "Nothing, where the decision was the one meant. Where a request \
                 was refused that should have been granted, the source names \
                 what decided it: the project's signed configuration, a \
                 package's rule, the person's answer or a failure, which the \
                 mediator's entries around this one name. A program refused \
                 is named with the listing its build laid beside its unit, \
                 whose path the message ends with, which says what it may do \
                 and why.",
        finding: None,
    };
}

/// Whether an entry whose `MESSAGE_ID` is `id` is an access record
/// ([`ACCESS_DECISION`]). Read here, beside the message, so that the one
/// place that says it stays the one place its constant is used
/// (C-WARNINGS-2): the test daemon counts a mediator's refusals by it.
#[must_use]
pub fn says_access_decided(id: &str) -> bool {
    super::id(&ACCESS_DECISION) == id
}
