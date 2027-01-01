// SPDX-License-Identifier: Apache-2.0

//! SPIFFE IDs (the SPIFFE ID standard, `standards/SPIFFE-ID.md`), whose
//! trust domain is the project domain (Q-365).
//!
//! A SPIFFE ID is `spiffe://` -- the scheme in lower case -- then the trust
//! domain, then a path or nothing: the trust domain of lower-case letters,
//! digits, dots, hyphens and underscores, 255 bytes at the most; the path
//! segments of `/`-separated letters, digits, dots, hyphens and
//! underscores, none empty, none `.` or `..`, and no `/` at the end; no
//! port, user, query or fragment; the whole 2048 bytes at the most.
//! [`SpiffeId::read`] holds a text to every one of these, and refuses
//! rather than normalises: an ID is compared byte for byte (§2.4), so a
//! text that names the same workload two ways is two IDs, and one of them
//! is refused.
//!
//! A workload's X.509-SVID carries its ID as the one URI of its
//! `subjectAltName` (the X.509-SVID standard, 2); atomos's workloads are
//! `spiffe://<domain>/workload/<name>` (roadmap M5.93), made by
//! [`SpiffeId::in_domain`].

use std::fmt;

use crate::domain::ProjectDomain;

/// The scheme and what follows it.
const SCHEME: &str = "spiffe://";

/// The longest a trust domain is (SPIFFE ID, 2.1).
const TRUST_DOMAIN: usize = 255;

/// The longest an ID is, written as a URI (SPIFFE ID, 2.3).
const LONGEST: usize = 2048;

atomos_error::error! {
    /// Why a text is no SPIFFE ID.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unidentified {
        /// It does not begin `spiffe://`, in lower case.
        #[error("a SPIFFE ID begins \"spiffe://\", in lower case (SPIFFE ID, 2)")]
        Scheme,
        /// The trust domain is empty, longer than 255 bytes, or holds a byte
        /// that is no lower-case letter, digit, dot, hyphen or underscore -- a
        /// port's colon and a user's at sign among them.
        #[error(
            "{domain:?} is no trust domain: one to 255 lower-case letters, digits, dots, hyphens \
             and underscores (SPIFFE ID, 2.1)"
        )]
        TrustDomain {
            /// The trust domain, as written.
            domain: String,
        },
        /// A segment of the path is empty, `.` or `..`, or holds a byte that
        /// is no letter, digit, dot, hyphen or underscore -- a query's question
        /// mark and a fragment's hash among them.
        #[error(
            "{segment:?} is no segment of a SPIFFE ID's path: letters, digits, dots, hyphens and \
             underscores, never empty, `.` or `..` (SPIFFE ID, 2.2)"
        )]
        Segment {
            /// The segment, as written.
            segment: String,
        },
        /// It is longer than 2048 bytes.
        #[error("the ID is {length} bytes long, and a SPIFFE ID is 2048 at the most (SPIFFE ID, 2.3)")]
        Long {
            /// Its length.
            length: usize,
        },
        /// It names a trust domain alone, where a workload's SVID names a
        /// workload in it.
        #[error(
            "{id} names its trust domain alone, where a workload's SVID names a path in it \
             (X.509-SVID, 2)"
        )]
        Pathless {
            /// The ID.
            id: String,
        },
        /// Its trust domain is not the project's.
        #[error("{id} is of the trust domain {domain:?}, and the project's is {project:?} (Q-365)")]
        Foreign {
            /// The ID.
            id: String,
            /// Its trust domain.
            domain: String,
            /// The project's domain.
            project: String,
        },
    }
}

/// A SPIFFE ID, held to the standard's grammar.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpiffeId {
    text: String,
    /// Where the path begins in `text`: its length where it has none.
    path: usize,
}

impl SpiffeId {
    /// `text` as a SPIFFE ID.
    ///
    /// # Errors
    ///
    /// [`Unidentified`] saying which rule of the standard's it breaks.
    pub fn read(text: &str) -> Result<Self, Unidentified> {
        if text.len() > LONGEST {
            return Err(Unidentified::Long { length: text.len() });
        }
        let rest = text.strip_prefix(SCHEME).ok_or(Unidentified::Scheme)?;
        let (domain, path) = rest.find('/').map_or((rest, ""), |at| rest.split_at(at));
        if domain.is_empty()
            || domain.len() > TRUST_DOMAIN
            || !domain.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'-' | b'_')
            })
        {
            return Err(Unidentified::TrustDomain {
                domain: domain.to_owned(),
            });
        }
        if let Some(segments) = path.strip_prefix('/')
            && let Some(segment) = segments.split('/').find(|segment| !is_segment(segment))
        {
            return Err(Unidentified::Segment {
                segment: segment.to_owned(),
            });
        }
        Ok(Self {
            text: text.to_owned(),
            path: SCHEME.len() + domain.len(),
        })
    }

    /// The ID of `path` -- its segments after the first `/` -- in the
    /// project's trust domain, `domain`.
    ///
    /// # Errors
    ///
    /// [`Unidentified`] where `path` is no path of the standard's.
    pub fn in_domain(domain: &ProjectDomain, path: &str) -> Result<Self, Unidentified> {
        Self::read(&format!("{SCHEME}{domain}/{path}"))
    }

    /// Its trust domain.
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        &self.text[SCHEME.len()..self.path]
    }

    /// Its path, from its first `/`; empty where it has none.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.text[self.path..]
    }

    /// The ID as a URI.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// It, where its trust domain is `domain`'s.
    ///
    /// # Errors
    ///
    /// [`Unidentified::Foreign`] where it is of another trust domain.
    pub fn of_project(self, domain: &ProjectDomain) -> Result<Self, Unidentified> {
        if self.trust_domain() == domain.as_str() {
            Ok(self)
        } else {
            Err(Unidentified::Foreign {
                domain: self.trust_domain().to_owned(),
                id: self.text,
                project: domain.as_str().to_owned(),
            })
        }
    }
}

impl SpiffeId {
    /// It, where it is a workload's of `domain`'s trust domain: of the
    /// project, and with a path, which a leaf SVID's ID has (X.509-SVID,
    /// section 2).
    ///
    /// # Errors
    ///
    /// [`Unidentified::Foreign`] or [`Unidentified::Pathless`].
    pub fn of_workload(self, domain: &ProjectDomain) -> Result<Self, Unidentified> {
        let id = self.of_project(domain)?;
        if id.path().is_empty() {
            Err(Unidentified::Pathless { id: id.text })
        } else {
            Ok(id)
        }
    }
}

impl fmt::Display for SpiffeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

/// Whether `segment` is one segment of a path: letters, digits, dots,
/// hyphens and underscores, neither empty nor `.` nor `..`.
fn is_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::{SpiffeId, Unidentified};
    use crate::domain::ProjectDomain;

    #[test]
    fn an_id_is_read_with_its_trust_domain_and_its_path() {
        let id = SpiffeId::read("spiffe://example.org/workload/web-1").expect("an ID");
        assert_eq!(id.trust_domain(), "example.org");
        assert_eq!(id.path(), "/workload/web-1");
        assert_eq!(id.to_string(), "spiffe://example.org/workload/web-1");
        let bare = SpiffeId::read("spiffe://example.org").expect("an ID");
        assert_eq!((bare.trust_domain(), bare.path()), ("example.org", ""));
        let domain = ProjectDomain::read("Example.Org").expect("a domain");
        let made = SpiffeId::in_domain(&domain, "workload/web-1").expect("an ID");
        assert_eq!(made, id);
        assert_eq!(made.of_project(&domain), Ok(id));
    }

    #[test]
    fn every_rule_of_the_standard_s_grammar_refuses_its_breach() {
        // One text per rule of SPIFFE ID 2.1-2.3, each at the rule's edge.
        let trust = |domain: &str| Unidentified::TrustDomain {
            domain: domain.to_owned(),
        };
        let segment = |segment: &str| Unidentified::Segment {
            segment: segment.to_owned(),
        };
        let longest_domain = "a".repeat(255);
        assert!(SpiffeId::read(&format!("spiffe://{longest_domain}")).is_ok());
        let longer_domain = "a".repeat(256);
        for (text, refusal) in [
            ("SPIFFE://example.org/a", Unidentified::Scheme),
            ("https://example.org/a", Unidentified::Scheme),
            ("spiffe:/example.org", Unidentified::Scheme),
            ("spiffe://", trust("")),
            ("spiffe:///a", trust("")),
            ("spiffe://Example.org/a", trust("Example.org")),
            ("spiffe://example.org:443/a", trust("example.org:443")),
            ("spiffe://user@example.org/a", trust("user@example.org")),
            (&*format!("spiffe://{longer_domain}"), trust(&longer_domain)),
            ("spiffe://example.org/", segment("")),
            ("spiffe://example.org/a//b", segment("")),
            ("spiffe://example.org/a/", segment("")),
            ("spiffe://example.org/./a", segment(".")),
            ("spiffe://example.org/a/..", segment("..")),
            ("spiffe://example.org/a?b", segment("a?b")),
            ("spiffe://example.org/a#b", segment("a#b")),
            ("spiffe://example.org/a%20b", segment("a%20b")),
        ] {
            assert_eq!(SpiffeId::read(text), Err(refusal), "{text:?}");
        }
        // 2048 bytes are an ID; 2049 are none.
        let path = "a".repeat(2048 - "spiffe://example.org/".len());
        assert!(SpiffeId::read(&format!("spiffe://example.org/{path}")).is_ok());
        let longer = format!("spiffe://example.org/{path}a");
        assert_eq!(
            SpiffeId::read(&longer),
            Err(Unidentified::Long { length: 2049 })
        );
        // Dots inside a segment are a segment's own.
        assert!(SpiffeId::read("spiffe://example.org/a.b/...").is_ok());
    }

    #[test]
    fn an_id_of_another_trust_domain_is_not_the_project_s() {
        let domain = ProjectDomain::read("example.org").expect("a domain");
        let foreign = SpiffeId::read("spiffe://example.com/workload/web").expect("an ID");
        let refused = foreign.of_project(&domain).expect_err("foreign");
        assert_eq!(
            refused.to_string(),
            "spiffe://example.com/workload/web is of the trust domain \"example.com\", and the \
             project's is \"example.org\" (Q-365)"
        );
        assert!(matches!(
            SpiffeId::in_domain(&domain, "a//b"),
            Err(Unidentified::Segment { .. })
        ));
    }
}
