// SPDX-License-Identifier: Apache-2.0

//! Effects outside the build (decision 0275 point 10): publication and a
//! request to a service are no resources of an image but steps of a plan,
//! checked and applied by one function, never kept by their content, a
//! drift a plan that is not empty. This module is their vocabulary, in the
//! canonical term a plan's digest takes in (Q-358).

use std::fmt;

use atomos_objects::{HttpsUrl, Invalid, Line, Name};

use crate::record_term::termed_record;
use crate::resource::Structured;
use crate::term::{Fields, Term, Termed, atom, refused};

/// A request's method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

impl Method {
    /// Every method, once.
    pub const EVERY: [Self; 5] = [Self::Get, Self::Post, Self::Put, Self::Patch, Self::Delete];

    /// The word HTTP writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

/// A status a response is expected to have: 100 to 599 (RFC 9110, 15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
                text: code.to_string(),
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

impl fmt::Display for Status {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// How a request authenticates: by a secret of the vault, by its
/// reference, never by a value written into the plan.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Effect {
    /// An image delivered to a machine (roadmap M9.72): what it reads is the
    /// machine's attested running image.
    Publish {
        /// The machine.
        machine: Name,
        /// The image's digest.
        image: [u8; 32],
    },
    /// A request to a service.
    Request(Request),
}

impl Effect {
    /// Its canonical text.
    #[must_use]
    pub fn canonical(&self) -> String {
        self.term().text()
    }

    /// The effect a canonical text spells.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text that spells no effect, or one in another
    /// spelling than its canonical text.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let effect = Self::from_term(&Term::read(text)?)?;
        if effect.canonical() != text {
            return Err(Invalid {
                text: text.to_owned(),
                what: "effect",
                why: "it is not the effect's one spelling",
            });
        }
        Ok(effect)
    }
}

impl Termed for Method {
    fn term(&self) -> Term {
        Term::atom(&self.word())
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        let word = atom(term, "method")?;
        Self::EVERY
            .into_iter()
            .find(|method| method.word() == word)
            .ok_or_else(|| {
                refused(
                    term,
                    "method",
                    "it is none of GET, POST, PUT, PATCH and DELETE",
                )
            })
    }
}

impl Termed for Status {
    fn term(&self) -> Term {
        Term::atom(&self)
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        let code = u32::from_term(term)?;
        u16::try_from(code)
            .ok()
            .and_then(|code| Self::new(code).ok())
            .ok_or_else(|| refused(term, "status", "it is not from 100 to 599"))
    }
}

impl Termed for Authentication {
    fn term(&self) -> Term {
        match self {
            Self::None => Term::atom(&"none"),
            Self::Bearer(secret) => Term::list("bearer", vec![secret.term()]),
            Self::Basic(secret) => Term::list("basic", vec![secret.term()]),
        }
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        if matches!(term, Term::Atom(word) if word == "none") {
            return Ok(Self::None);
        }
        let head = term.head().unwrap_or_default();
        let mut fields = Fields::of(term, head, "authentication")?;
        let authentication = match head {
            "bearer" => Self::Bearer(fields.next()?),
            "basic" => Self::Basic(fields.next()?),
            _ => {
                return Err(refused(
                    term,
                    "authentication",
                    "it is none of none, bearer and basic",
                ));
            }
        };
        fields.end()?;
        Ok(authentication)
    }
}

termed_record!(
    Request,
    "request",
    "request",
    summary,
    method,
    url,
    body,
    expected,
    idempotency,
    authentication
);

impl Termed for Effect {
    fn term(&self) -> Term {
        match self {
            Self::Publish { machine, image } => {
                Term::list("publish", vec![machine.term(), image.term()])
            }
            Self::Request(request) => request.term(),
        }
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        if term.head() == Some("request") {
            return Request::from_term(term).map(Self::Request);
        }
        let mut fields = Fields::of(term, "publish", "effect")?;
        let effect = Self::Publish {
            machine: fields.next()?,
            image: fields.next()?,
        };
        fields.end()?;
        Ok(effect)
    }
}

#[cfg(test)]
mod tests {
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
        for method in Method::EVERY {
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
        let words: Vec<&str> = Method::EVERY.into_iter().map(Method::word).collect();
        assert_eq!(words, ["GET", "POST", "PUT", "PATCH", "DELETE"]);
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

    /// Verifies: REQ-RESOURCE-13. Technique: syntax, each production mutated
    /// once. Oracle: specification.
    #[test]
    fn a_text_that_spells_no_effect_is_refused_saying_why() {
        // Syntax, each production mutated. Oracle: the grammar.
        let url = "https://x";
        let cases = [
            (
                format!("(publish r {})", "ab".repeat(31)),
                "it is not 64 lower-case hexadecimal digits",
            ),
            ("(publish r)".to_owned(), "it has too few fields"),
            (
                "(deliver r)".to_owned(),
                "it is not a list headed by its kind's word",
            ),
            (
                format!("(request s FETCH {url} () 200 () none)"),
                "it is none of GET, POST, PUT, PATCH and DELETE",
            ),
            (
                format!("(request s GET {url} () 600 () none)"),
                "it is not from 100 to 599",
            ),
            (
                format!("(request s GET {url} () 4294967296 () none)"),
                "it is no number in decimal without a leading zero that 32 bits hold",
            ),
            (
                format!("(request s GET {url} () 70000 () none)"),
                "it is not from 100 to 599",
            ),
            (
                format!("(request s GET {url} () 200 () (digest k))"),
                "it is none of none, bearer and basic",
            ),
            (
                format!("(request s GET {url} () 200 () (bearer k j))"),
                "it has too many fields",
            ),
            (
                "(request s GET http://x () 200 () none)".to_owned(),
                "it does not start with https://",
            ),
            (
                "(request s GET https://x () 200 () none) ".to_owned(),
                "something follows the term",
            ),
            (
                format!(
                    "(request s GET {url} ((map (b (integer 1)) (a (integer 2)))) 200 () none)"
                ),
                "it is not the effect's one spelling",
            ),
        ];
        for (text, why) in cases {
            assert_eq!(
                Effect::read(&text).map_err(|error| error.why),
                Err(why),
                "{text}"
            );
        }
        assert_eq!(
            Effect::read("(publish \"r\" x)").map_err(|error| error.why),
            Err("an atom is quoted that is written bare")
        );
    }
}
