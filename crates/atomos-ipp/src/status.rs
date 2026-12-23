// SPDX-License-Identifier: Apache-2.0

//! The status an answer carries (RFC 8011 section 13.1, PWG 5100.x): its
//! class, read from its range, and its name where IPP gives it one.

use std::fmt;

/// A status code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Status(pub u16);

/// What kind of answer a status is, by its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// 0x0000 to 0x00FF: the request was done.
    Successful,
    /// 0x0100 to 0x01FF.
    Informational,
    /// 0x0300 to 0x03FF.
    Redirection,
    /// 0x0400 to 0x04FF: the client's request was wrong or not allowed.
    ClientError,
    /// 0x0500 to 0x05FF: the printer could not do what it was asked.
    ServerError,
    /// Any other range, which IPP leaves unassigned.
    Unassigned,
}

/// The codes IPP names, each with its name.
const NAMED: [(u16, &str); 39] = [
    (0x0000, "successful-ok"),
    (0x0001, "successful-ok-ignored-or-substituted-attributes"),
    (0x0002, "successful-ok-conflicting-attributes"),
    (0x0003, "successful-ok-ignored-subscriptions"),
    (0x0005, "successful-ok-too-many-events"),
    (0x0007, "successful-ok-events-complete"),
    (0x0400, "client-error-bad-request"),
    (0x0401, "client-error-forbidden"),
    (0x0402, "client-error-not-authenticated"),
    (0x0403, "client-error-not-authorized"),
    (0x0404, "client-error-not-possible"),
    (0x0405, "client-error-timeout"),
    (0x0406, "client-error-not-found"),
    (0x0407, "client-error-gone"),
    (0x0408, "client-error-request-entity-too-large"),
    (0x0409, "client-error-request-value-too-long"),
    (0x040A, "client-error-document-format-not-supported"),
    (0x040B, "client-error-attributes-or-values-not-supported"),
    (0x040C, "client-error-uri-scheme-not-supported"),
    (0x040D, "client-error-charset-not-supported"),
    (0x040E, "client-error-conflicting-attributes"),
    (0x040F, "client-error-compression-not-supported"),
    (0x0410, "client-error-compression-error"),
    (0x0411, "client-error-document-format-error"),
    (0x0412, "client-error-document-access-error"),
    (0x0420, "client-error-not-fetchable"),
    (0x0500, "server-error-internal-error"),
    (0x0501, "server-error-operation-not-supported"),
    (0x0502, "server-error-service-unavailable"),
    (0x0503, "server-error-version-not-supported"),
    (0x0504, "server-error-device-error"),
    (0x0505, "server-error-temporary-error"),
    (0x0506, "server-error-not-accepting-jobs"),
    (0x0507, "server-error-busy"),
    (0x0508, "server-error-job-canceled"),
    (0x0509, "server-error-multiple-document-jobs-not-supported"),
    (0x050A, "server-error-printer-is-deactivated"),
    (0x050B, "server-error-too-many-jobs"),
    (0x050C, "server-error-too-many-documents"),
];

impl Status {
    /// `successful-ok`.
    pub const OK: Self = Self(0x0000);

    /// Its class.
    #[must_use]
    pub fn class(self) -> Class {
        match self.0 {
            0x0000..=0x00FF => Class::Successful,
            0x0100..=0x01FF => Class::Informational,
            0x0300..=0x03FF => Class::Redirection,
            0x0400..=0x04FF => Class::ClientError,
            0x0500..=0x05FF => Class::ServerError,
            _ => Class::Unassigned,
        }
    }

    /// Whether the request was done: a status of success, or of
    /// information.
    #[must_use]
    pub fn is_done(self) -> bool {
        matches!(self.class(), Class::Successful | Class::Informational)
    }

    /// Whether the printer says the same request may be done later: busy,
    /// unavailable for now, or failing for a while.
    #[must_use]
    pub fn is_temporary(self) -> bool {
        matches!(self.0, 0x0502 | 0x0505 | 0x0507)
    }

    /// Its name, where IPP gives it one.
    #[must_use]
    pub fn word(self) -> Option<&'static str> {
        NAMED
            .iter()
            .find(|(code, _)| *code == self.0)
            .map(|(_, word)| *word)
    }
}

impl fmt::Display for Status {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.word() {
            Some(word) => write!(formatter, "{word} (0x{:04x})", self.0),
            None => write!(formatter, "status 0x{:04x}", self.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Class, NAMED, Status};

    #[test]
    fn a_status_is_classed_by_its_range() {
        assert_eq!(Status(0x0000).class(), Class::Successful);
        assert_eq!(Status(0x00FF).class(), Class::Successful);
        assert_eq!(Status(0x0100).class(), Class::Informational);
        assert_eq!(Status(0x0200).class(), Class::Unassigned);
        assert_eq!(Status(0x0301).class(), Class::Redirection);
        assert_eq!(Status(0x040A).class(), Class::ClientError);
        assert_eq!(Status(0x0507).class(), Class::ServerError);
        assert_eq!(Status(0x0600).class(), Class::Unassigned);
        assert!(Status::OK.is_done());
        assert!(Status(0x0101).is_done());
        assert!(!Status(0x0400).is_done());
        assert!(!Status(0x0301).is_done());
    }

    #[test]
    fn busy_unavailable_and_temporary_failures_may_be_asked_again() {
        for code in [0x0502, 0x0505, 0x0507] {
            assert!(Status(code).is_temporary());
        }
        for code in [0x0000, 0x0400, 0x0500, 0x0506] {
            assert!(!Status(code).is_temporary());
        }
    }

    #[test]
    fn a_status_is_said_by_its_name_and_code_or_its_code_alone() {
        assert_eq!(
            Status(0x040A).to_string(),
            "client-error-document-format-not-supported (0x040a)"
        );
        assert_eq!(Status(0x04FF).to_string(), "status 0x04ff");
        assert_eq!(Status(0x04FF).word(), None);
        let mut codes: Vec<u16> = NAMED.iter().map(|(code, _)| *code).collect();
        codes.dedup();
        assert_eq!(codes.len(), NAMED.len());
        assert!(codes.is_sorted());
    }
}
