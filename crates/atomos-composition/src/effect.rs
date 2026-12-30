// SPDX-License-Identifier: Apache-2.0

//! Effects outside the build (decision 0275 point 10): publication and a
//! request to a service are no resources of an image but steps of a plan,
//! checked and applied by one function, never kept by their content, a
//! drift a plan that is not empty. This module is their vocabulary, in the
//! canonical term a plan's digest takes in (Q-358).

use atomos_objects::{HttpsUrl, Invalid, Line, Name};
use serde::{Deserialize, Serialize};

use crate::resource::Structured;
use crate::term::{self, NoTerm};

/// A request's method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
}

/// A status a response is expected to have: 100 to 599 (RFC 9110, 15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(into = "u16", try_from = "u16")]
pub struct Status(u16);

impl Status {
    /// The status `code` is.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a code outside 100 to 599.
    pub fn new(code: u16) -> Result<Self, Invalid> {
        if !(100..=599).contains(&code) {
            return Err(Invalid {
                what: "status",
                why: "it is not from 100 to 599",
            });
        }
        Ok(Self(code))
    }

    /// The code.
    #[must_use]
    pub fn code(self) -> u16 {
        self.0
    }
}

/// How a request authenticates: by a secret of the vault, by its
/// reference, never by a value written into the plan.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Authentication {
    /// None.
    None,
    /// A bearer token (RFC 6750).
    Bearer(Name),
    /// A user and password (RFC 7617).
    Basic(Name),
}

/// A request to a service: what it is said to do in the plan, and exactly
/// how it is made (the pluginboundary study's finding, report §7).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename = "request")]
pub struct Request {
    /// What it does, said for the plan.
    pub summary: Line,
    /// Its method.
    pub method: Method,
    /// Where it goes.
    pub url: HttpsUrl,
    /// Its body, a typed value written as JSON; none for none.
    pub body: Option<Structured>,
    /// The status that says it was done.
    pub expected: Status,
    /// The key that makes a second sending of it no second effect, where
    /// the service takes one (`Idempotency-Key`).
    pub idempotency: Option<Line>,
    /// How it authenticates.
    pub authentication: Authentication,
}

/// An effect on the world outside the build.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Effect {
    /// An image delivered to a machine (roadmap M9.72): what it reads is the
    /// machine's attested running image.
    Publish {
        /// The machine.
        machine: Name,
        /// The image's digest.
        #[serde(with = "term::digest")]
        image: [u8; 32],
    },
    /// A request to a service.
    Request(Request),
}

impl Effect {
    /// Its canonical text.
    #[must_use]
    pub fn canonical(&self) -> String {
        term::text(self)
    }

    /// The effect a canonical text spells.
    ///
    /// # Errors
    ///
    /// [`NoTerm`] for a text that spells no effect, or one in another
    /// spelling than its canonical text.
    pub fn read(text: &str) -> Result<Self, NoTerm> {
        let effect: Self = term::read(text)?;
        term::spelled(text, &effect.canonical(), "the effect")?;
        Ok(effect)
    }
}

impl From<Status> for u16 {
    fn from(status: Status) -> Self {
        status.0
    }
}

impl TryFrom<u16> for Status {
    type Error = Invalid;

    fn try_from(code: u16) -> Result<Self, Invalid> {
        Self::new(code)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_objects::{HttpsUrl, Line, Name};

    use super::{Authentication, Effect, Method, Request, Status};
    use crate::resource::{Form, Structured};

    fn request(method: Method, authentication: Authentication, body: Option<Structured>) -> Effect {
        Effect::Request(Request {
            summary: Line::read("register the runner")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            method,
            url: HttpsUrl::read("https://ci.example/api/runners")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            body,
            expected: Status::new(201)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            idempotency: Line::read("runner-1").ok(),
            authentication,
        })
    }

    fn name(text: &str) -> Name {
        Name::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Verifies: REQ-RESOURCE-13. Technique: boundary value analysis -- a
    /// body nested as deep as a structured value may be. Oracle: relation
    /// (the round trip).
    #[test]
    fn a_body_nested_as_deep_as_it_may_be_reads_back() {
        let mut body = Structured::new(Form::Integer(1))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for _ in 0..Structured::NESTING {
            body = Structured::new(Form::List(vec![body]))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let effect = request(Method::Put, Authentication::None, Some(body));
        assert_eq!(Effect::read(&effect.canonical()), Ok(effect));
    }

    /// Verifies: REQ-RESOURCE-13. Technique: partition, every variant. Oracle:
    /// relation (the round trip).
    #[test]
    fn every_effect_has_one_text_and_reads_back_as_itself() {
        // Partition: every method, every authentication, a body and none,
        // and publication. Oracle: relation (the round trip), and the
        // grammar for one text written out by hand.
        let publish = Effect::Publish {
            machine: name("router"),
            image: [0xab; 32],
        };
        assert_eq!(
            publish.canonical(),
            format!("(publish router {})", "ab".repeat(32))
        );
        let mut effects = vec![publish];
        let methods = [
            (Method::Get, "GET"),
            (Method::Post, "POST"),
            (Method::Put, "PUT"),
            (Method::Patch, "PATCH"),
            (Method::Delete, "DELETE"),
        ];
        for (method, word) in methods {
            assert_eq!(crate::term::text(&method), word);
            for authentication in [
                Authentication::None,
                Authentication::Bearer(name("ci-token")),
                Authentication::Basic(name("ci-login")),
            ] {
                effects.push(request(method, authentication, None));
            }
        }
        effects.push(request(
            Method::Post,
            Authentication::None,
            Structured::new(Form::Boolean(true)).ok(),
        ));
        assert_eq!(
            effects[1].canonical(),
            "(request \"register the runner\" GET https://ci.example/api/runners () 201 \
             (runner-1) none)"
        );
        for effect in effects {
            assert_eq!(Effect::read(&effect.canonical()), Ok(effect.clone()));
        }
    }

    /// Verifies: REQ-RESOURCE-13, REQ-RESOURCE-14. Technique: syntax, every
    /// field given. Oracle: the known answer -- the text the writer before
    /// serde wrote of the same request (termserde, on 0e1ce673f80), field by
    /// field: the key an effect is recorded by is the key it was.
    #[test]
    fn a_request_s_text_is_its_fields_in_order() {
        let structured = |form: Form| {
            Structured::new(form).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        let line = |text: &str| {
            Line::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        let body = structured(Form::Map(BTreeMap::from([
            (line("name"), structured(Form::Text(line("runner \"one\"")))),
            (
                line("tags"),
                structured(Form::List(vec![
                    structured(Form::Integer(-7)),
                    structured(Form::Boolean(false)),
                ])),
            ),
        ])));
        let effect = request(
            Method::Post,
            Authentication::Bearer(name("ci-token")),
            Some(body),
        );
        let text = "(request \"register the runner\" POST https://ci.example/api/runners \
                    ((map (name (text \"runner \\\"one\\\"\")) (tags (list (integer -7) \
                    (boolean no))))) 201 (runner-1) (bearer ci-token))";
        assert_eq!(effect.canonical(), text);
        assert_eq!(Effect::read(text), Ok(effect));
    }

    /// Verifies: REQ-RESOURCE-13. Technique: boundary value analysis (0, 99,
    /// 100, 599, 600). Oracle: specification (RFC 9110, 15).
    #[test]
    fn a_status_is_from_100_to_599() {
        // Boundary. Oracle: RFC 9110, section 15.
        for code in [100, 599] {
            assert_eq!(Status::new(code).map(Status::code), Ok(code));
        }
        for code in [0, 99, 600] {
            assert_eq!(
                Status::new(code).map_err(|error| error.why),
                Err("it is not from 100 to 599")
            );
        }
    }

    /// Verifies: REQ-RESOURCE-13, REQ-RESOURCE-85. Technique: syntax, each
    /// production mutated once. Oracle: specification -- each refusal names
    /// the line, the column and the path of the part refused, the kind
    /// found and what was expected, never what the text holds there.
    #[test]
    fn a_text_that_spells_no_effect_is_refused_saying_where_and_why() {
        // Syntax, each production mutated. Oracle: the grammar.
        let url = "https://x";
        let number =
            "an atom that is no number in decimal without a leading zero that 16 bits hold";
        let cases = [
            (
                format!("(publish r {})", "ab".repeat(31)),
                "line 1, column 12, at publish.image: its length is 31, not that of a SHA-256 \
                 digest of 32 bytes"
                    .to_owned(),
            ),
            (
                format!("(publish r {})", "AB".repeat(32)),
                "line 1, column 12, at publish.image: an atom that is not lower-case hexadecimal \
                 digits, two to a byte"
                    .to_owned(),
            ),
            (
                "(publish r)".to_owned(),
                "line 1, column 1, at publish: too few fields: 1, where 2 written".to_owned(),
            ),
            (
                "(deliver r)".to_owned(),
                "line 1, column 1: a word that is none of the words publish, request".to_owned(),
            ),
            (
                format!("(request s FETCH {url} () 200 () none)"),
                "line 1, column 12, at request.method: a word that is none of the words GET, \
                 POST, PUT, PATCH, DELETE"
                    .to_owned(),
            ),
            (
                format!("(request s GET {url} () 600 () none)"),
                "line 1, column 29, at request.expected: the value is no status: it is not from \
                 100 to 599"
                    .to_owned(),
            ),
            (
                format!("(request s GET {url} () 70000 () none)"),
                format!("line 1, column 29, at request.expected: {number}"),
            ),
            (
                format!("(request s GET {url} () 200 () (digest k))"),
                "line 1, column 36, at request.authentication: a word that is none of the words \
                 none, bearer, basic"
                    .to_owned(),
            ),
            (
                format!("(request s GET {url} () 200 () (bearer k j))"),
                "line 1, column 46, at request.authentication.bearer: too many fields: 2, where 1 \
                 written"
                    .to_owned(),
            ),
            (
                "(request s GET http://x () 200 () none)".to_owned(),
                "line 1, column 16, at request.url: the value is no https URL: it does not start \
                 with https://"
                    .to_owned(),
            ),
            (
                "(request s GET https://x () 200 () none) ".to_owned(),
                "line 1, column 41: no term: something follows the term".to_owned(),
            ),
            (
                format!(
                    "(request s GET {url} ((map (b (integer 1)) (a (integer 2)))) 200 () none)"
                ),
                "line 1, column 33: the effect is not written in its one spelling".to_owned(),
            ),
            (
                "(publish \"r\" x)".to_owned(),
                "line 1, column 10: no term: an atom is quoted that is written bare".to_owned(),
            ),
        ];
        for (text, said) in cases {
            assert_eq!(
                Effect::read(&text).map_err(|refusal| refusal.to_string()),
                Err(said),
                "{text}"
            );
        }
    }
}
