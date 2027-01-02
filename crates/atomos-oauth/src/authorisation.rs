// SPDX-License-Identifier: Apache-2.0

//! The authorisation endpoint's messages: the request a client sends a
//! person's browser with (RFC 6749 section 4.1.1; RFC 7636 section 4.3;
//! OpenID Connect Core section 3.1.2.1), inline or by the reference a
//! pushed request gave it (RFC 9126 section 4), and the response the
//! provider redirects the browser back with (RFC 6749 sections 4.1.2 and
//! 4.1.2.1; RFC 9207).
//!
//! What RFC 9700 leaves no client cannot be read: the one response type is
//! `code`, the one response mode the query; a request without PKCE's
//! `S256` challenge -- which RFC 7636 would read as `plain` where the
//! method is left out -- is refused; a request object (`request`) is not
//! taken. A response always names the issuer (RFC 9207), and the client's
//! one check of it, [`Response::checked`], holds the issuer and the state
//! to the ones it expects before it believes the code.

use crate::error_response::{self, Code};
use crate::form::{self, Parameters};
use crate::pkce::{self, Challenge, Method};
use crate::pushed::RequestUri;
use crate::scope::{self, Scope};
use crate::{Bearer, authentication, grammar};

/// Why an authorisation request or response is refused as read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is no form of parameters given once.
    #[error("the parameters are unreadable")]
    Form(#[source] form::Error),
    /// A parameter it needs is missing: its name.
    #[error("the parameter `{0}` is missing")]
    Missing(&'static str),
    /// A parameter holds a value outside its grammar: its name.
    #[error("the parameter `{0}` holds no value of its grammar")]
    Value(&'static str),
    /// The response type is not `code`.
    #[error("the response type is not code")]
    ResponseType,
    /// The response mode is not `query`.
    #[error("the response mode is not query")]
    ResponseMode,
    /// The PKCE challenge or its method is refused.
    #[error("the PKCE challenge is refused")]
    Pkce(#[source] pkce::Error),
    /// The scope is malformed.
    #[error("the scope is malformed")]
    Scope(#[source] scope::Error),
    /// A request object is given, which atomos does not take.
    #[error("a request object is not taken")]
    RequestObject,
    /// The `prompt` names `none` beside another value, or a value OpenID
    /// Connect does not define.
    #[error("the prompt is none beside another value, or no value of OpenID Connect's")]
    Prompt,
    /// The response's error is malformed.
    #[error("the error response is malformed")]
    ErrorResponse(#[source] error_response::Error),
    /// The response names another issuer than the one asked (RFC 9207
    /// section 2.4), or none.
    #[error("the response names another issuer than the one asked")]
    Issuer,
    /// The response's state is not the one the request sent.
    #[error("the response's state is not the request's")]
    State,
}

impl Error {
    /// The OAuth error code the provider answers a refused request with.
    #[must_use]
    pub const fn code(&self) -> Code {
        match self {
            Self::ResponseType => Code::UnsupportedResponseType,
            Self::Scope(_) => Code::InvalidScope,
            Self::RequestObject => Code::RequestNotSupported,
            _ => Code::InvalidRequest,
        }
    }
}

/// `prompt`'s values (OpenID Connect Core section 3.1.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Prompt {
    /// No page is shown: an error where one would be needed.
    None,
    /// The person logs in again.
    Login,
    /// The person is asked to consent.
    Consent,
    /// The person chooses an account.
    SelectAccount,
}

impl Prompt {
    /// Every value.
    pub const ALL: [Self; 4] = [Self::None, Self::Login, Self::Consent, Self::SelectAccount];

    /// Its name, as `prompt` writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Login => "login",
            Self::Consent => "consent",
            Self::SelectAccount => "select_account",
        }
    }
}

/// An authorisation request's own parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// `client_id`.
    pub client_id: String,
    /// `redirect_uri`, held to the client's registered ones by
    /// [`crate::redirect::RedirectUri::matches`].
    pub redirect_uri: Option<String>,
    /// `scope`.
    pub scope: Option<Scope>,
    /// `state`, which the response carries back.
    pub state: Option<String>,
    /// `code_challenge`, by `S256`.
    pub challenge: Challenge,
    /// `nonce`, which the ID token carries back.
    pub nonce: Option<String>,
    /// `prompt`, in the order given.
    pub prompt: Vec<Prompt>,
    /// `max_age`, in seconds.
    pub max_age: Option<u64>,
    /// `login_hint`: how the person may be known, as the client knows
    /// them -- any text but a control character, since OpenID Connect Core
    /// section 3.1.2.1 sets it no grammar and a person's name or address
    /// is not ASCII's alone.
    pub login_hint: Option<String>,
}

impl Request {
    /// The request `form` holds.
    pub(crate) fn from_form(form: &Parameters) -> Result<Self, Error> {
        if form.value("request").is_some() {
            return Err(Error::RequestObject);
        }
        match form.value("response_type") {
            Some("code") => {}
            Some(_) => return Err(Error::ResponseType),
            None => return Err(Error::Missing("response_type")),
        }
        match form.value("response_mode") {
            None | Some("query") => {}
            Some(_) => return Err(Error::ResponseMode),
        }
        let client_id = form.value("client_id").ok_or(Error::Missing("client_id"))?;
        let client_id =
            authentication::identifier(client_id).map_err(|_| Error::Value("client_id"))?;
        let redirect_uri = form
            .value("redirect_uri")
            .map(|uri| {
                atomos_uri::Reference::read(uri)
                    .ok()
                    .filter(|reference| reference.scheme().is_some())
                    .map(|_| uri.to_owned())
                    .ok_or(Error::Value("redirect_uri"))
            })
            .transpose()?;
        let method = form
            .value("code_challenge_method")
            .ok_or(Error::Pkce(pkce::Error::Plain))?;
        let Method::S256 = method.parse::<Method>().map_err(Error::Pkce)?;
        let challenge = form
            .value("code_challenge")
            .ok_or(Error::Missing("code_challenge"))
            .and_then(|challenge| Challenge::read(challenge).map_err(Error::Pkce))?;
        let prompt = form
            .value("prompt")
            .map(prompts)
            .transpose()?
            .unwrap_or_default();
        let max_age = form
            .value("max_age")
            .map(|age| age.parse::<u64>().map_err(|_| Error::Value("max_age")))
            .transpose()?;
        Ok(Self {
            client_id,
            redirect_uri,
            scope: form
                .value("scope")
                .map(Scope::read)
                .transpose()
                .map_err(Error::Scope)?,
            state: visible(form, "state")?,
            challenge,
            nonce: visible(form, "nonce")?,
            prompt,
            max_age,
            login_hint: uncontrolled(form, "login_hint")?,
        })
    }

    /// The request written into `form`.
    pub(crate) fn write_form(&self, form: &mut Parameters) {
        form.set("response_type", "code");
        form.set("client_id", self.client_id.clone());
        form.set_some("redirect_uri", self.redirect_uri.clone());
        form.set_some("scope", self.scope.as_ref().map(Scope::to_string));
        form.set_some("state", self.state.clone());
        form.set("code_challenge", self.challenge.to_string());
        form.set("code_challenge_method", Method::S256.word());
        form.set_some("nonce", self.nonce.clone());
        let prompt = self
            .prompt
            .iter()
            .map(|prompt| prompt.word())
            .collect::<Vec<_>>();
        form.set("prompt", prompt.join(" "));
        form.set_some("max_age", self.max_age.map(|age| age.to_string()));
        form.set_some("login_hint", self.login_hint.clone());
    }

    /// The request as the authorisation endpoint's query, without its `?`.
    #[must_use]
    pub fn write(&self) -> String {
        let mut form = Parameters::default();
        self.write_form(&mut form);
        form.write()
    }
}

/// The value of `name` in `form`, held to `VSCHAR`.
fn visible(form: &Parameters, name: &'static str) -> Result<Option<String>, Error> {
    form.value(name)
        .map(|value| {
            grammar::visible(value)
                .then(|| value.to_owned())
                .ok_or(Error::Value(name))
        })
        .transpose()
}

/// The value of `name` in `form`, any text without a control character.
fn uncontrolled(form: &Parameters, name: &'static str) -> Result<Option<String>, Error> {
    form.value(name)
        .map(|value| {
            (!value.chars().any(char::is_control))
                .then(|| value.to_owned())
                .ok_or(Error::Value(name))
        })
        .transpose()
}

/// `prompt`'s values: space-delimited, none given twice, `none` alone.
fn prompts(text: &str) -> Result<Vec<Prompt>, Error> {
    let mut prompts = Vec::new();
    for word in text.split(' ') {
        let prompt = Prompt::ALL
            .into_iter()
            .find(|prompt| prompt.word() == word)
            .ok_or(Error::Prompt)?;
        if prompts.contains(&prompt) {
            return Err(Error::Prompt);
        }
        prompts.push(prompt);
    }
    if prompts.len() > 1 && prompts.contains(&Prompt::None) {
        return Err(Error::Prompt);
    }
    Ok(prompts)
}

/// A request by reference to a pushed one (RFC 9126 section 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Referenced {
    /// `client_id`, which must be the pushing client's.
    pub client_id: String,
    /// `request_uri`, the pushed request's reference.
    pub request_uri: RequestUri,
}

/// What the authorisation endpoint is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// The request, its parameters in the query.
    Inline(Request),
    /// A pushed request, by its reference: every other parameter is
    /// passed over, the pushed request alone counting (RFC 9126 section
    /// 4).
    Pushed(Referenced),
}

impl Asked {
    /// What the query `query`, without its `?`, asks.
    ///
    /// # Errors
    ///
    /// [`Error`] where it asks nothing the provider takes.
    pub fn read(query: &[u8]) -> Result<Self, Error> {
        let form = Parameters::read(query).map_err(Error::Form)?;
        match form.value("request_uri") {
            Some(uri) => {
                let client_id = form.value("client_id").ok_or(Error::Missing("client_id"))?;
                Ok(Self::Pushed(Referenced {
                    client_id: authentication::identifier(client_id)
                        .map_err(|_| Error::Value("client_id"))?,
                    request_uri: RequestUri::read(uri).map_err(|_| Error::Value("request_uri"))?,
                }))
            }
            None => Request::from_form(&form).map(Self::Inline),
        }
    }

    /// The query it is, without its `?`.
    #[must_use]
    pub fn write(&self) -> String {
        match self {
            Self::Inline(request) => request.write(),
            Self::Pushed(referenced) => {
                let mut form = Parameters::default();
                form.set("client_id", referenced.client_id.clone());
                form.set("request_uri", referenced.request_uri.as_str());
                form.write()
            }
        }
    }
}

/// How an authorisation ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Granted: the authorisation code.
    Code(Bearer),
    /// Refused.
    Refused(error_response::Response),
}

/// The authorisation response: its outcome, the request's state, and the
/// issuer that answers (RFC 9207 section 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The code, or the error.
    pub outcome: Outcome,
    /// `state`, the request's.
    pub state: Option<String>,
    /// `iss`, the provider's issuer identifier.
    pub issuer: String,
}

impl Response {
    /// The response the redirect's query `query`, without its `?`, holds.
    ///
    /// # Errors
    ///
    /// [`Error`] where it holds none, and [`Error::Issuer`] where it names
    /// no issuer: every provider a client of atomos asks names one.
    pub fn read(query: &[u8]) -> Result<Self, Error> {
        let form = Parameters::read(query).map_err(Error::Form)?;
        let refused = error_response::Response::from_form(&form).map_err(Error::ErrorResponse)?;
        let outcome = if let Some(refused) = refused {
            Outcome::Refused(refused)
        } else {
            let code = visible(&form, "code")?.ok_or(Error::Missing("code"))?;
            Outcome::Code(Bearer::from(code))
        };
        Ok(Self {
            outcome,
            state: visible(&form, "state")?,
            issuer: form.value("iss").ok_or(Error::Issuer)?.to_owned(),
        })
    }

    /// The response's parameters, as a query without its `?`.
    #[must_use]
    pub fn write(&self) -> String {
        let mut form = Parameters::default();
        match &self.outcome {
            Outcome::Code(code) => form.set("code", code.text()),
            Outcome::Refused(refused) => refused.write_form(&mut form),
        }
        form.set_some("state", self.state.clone());
        form.set("iss", self.issuer.clone());
        form.write()
    }

    /// The URI the browser is sent to: `redirect_uri`, the one the request
    /// named, its own query kept and the response's parameters after it
    /// (RFC 6749 section 3.1.2).
    #[must_use]
    pub fn redirected(&self, redirect_uri: &str) -> String {
        let separator = if redirect_uri.contains('?') { '&' } else { '?' };
        format!("{redirect_uri}{separator}{}", self.write())
    }

    /// The outcome, once the response is held to the issuer the client
    /// asked, compared as strings (RFC 9207 section 2.4), and to the state
    /// its request sent (RFC 6749 section 10.12): the client's one check
    /// before it believes a code.
    ///
    /// # Errors
    ///
    /// [`Error::Issuer`] or [`Error::State`].
    pub fn checked(&self, issuer: &str, state: Option<&str>) -> Result<&Outcome, Error> {
        if self.issuer != issuer {
            return Err(Error::Issuer);
        }
        if self.state.as_deref() != state {
            return Err(Error::State);
        }
        Ok(&self.outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::{Asked, Error, Outcome, Prompt, Request, Response};
    use crate::Bearer;
    use crate::error_response::{self, Code};
    use crate::pkce::{self, Challenge};

    /// RFC 7636 appendix B's challenge.
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    /// The request `query` holds, inline.
    fn inline(query: &str) -> Result<Request, Error> {
        match Asked::read(query.as_bytes())? {
            Asked::Inline(request) => Ok(request),
            Asked::Pushed(_) => panic!("a request by reference"),
        }
    }

    /// Verifies: REQ-IDENTITY-337. Technique: partition. Oracle: specification, relation.
    /// RFC 6749 section 4.1.1's request with RFC 7636 appendix B's challenge,
    /// and RFC 9126 sections 1 and 4's requests by reference, read and written
    /// back.
    #[test]
    fn the_rfcs_requests_read_and_write_back() {
        let query = format!(
            "response_type=code&client_id=s6BhdRkqt3&state=xyz\
             &redirect_uri=https%3A%2F%2Fclient%2Eexample%2Ecom%2Fcb\
             &code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        let request = inline(&query).expect("RFC 6749's request");
        assert_eq!(request.client_id, "s6BhdRkqt3");
        assert_eq!(request.state.as_deref(), Some("xyz"));
        assert_eq!(
            request.redirect_uri.as_deref(),
            Some("https://client.example.com/cb")
        );
        assert_eq!(
            request.challenge,
            Challenge::read(CHALLENGE).expect("a challenge")
        );
        assert_eq!(inline(&request.write()), Ok(request));
        for (query, client_id, uri) in [
            (
                "client_id=CLIENT1234&request_uri=urn%3Aexample%3Abwc4JK-ESC0w8acc191e-Y1LTC2",
                "CLIENT1234",
                "urn:example:bwc4JK-ESC0w8acc191e-Y1LTC2",
            ),
            (
                "client_id=s6BhdRkqt3&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3A6esc_11ACC5bwc014ltc14eY22c",
                "s6BhdRkqt3",
                "urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c",
            ),
        ] {
            let asked = Asked::read(query.as_bytes()).expect("RFC 9126's request");
            let Asked::Pushed(referenced) = &asked else {
                panic!("an inline request");
            };
            assert_eq!(referenced.client_id, client_id);
            assert_eq!(referenced.request_uri.as_str(), uri);
            assert_eq!(Asked::read(asked.write().as_bytes()), Ok(asked.clone()));
        }
    }

    /// Verifies: REQ-IDENTITY-337. Technique: partition. Oracle: specification.
    /// Each parameter, RFC 6749's example without PKCE among them (RFC 9700
    /// section 2.1.1; RFC 7636 section 4.3; RFC 6749 section 3.1.1; OpenID
    /// Connect Core section 3.1.2.1).
    #[test]
    fn what_rfc_9700_leaves_no_client_is_refused() {
        let with = |rest: &str| {
            format!(
                "response_type=code&client_id=c&code_challenge={CHALLENGE}&code_challenge_method=S256{rest}"
            )
        };
        assert!(inline(&with("")).is_ok());
        // RFC 6749 section 4.1.1's request as printed: no PKCE, read as `plain`.
        assert_eq!(
            inline(
                "response_type=code&client_id=s6BhdRkqt3&state=xyz&redirect_uri=https%3A%2F%2Fclient%2Eexample%2Ecom%2Fcb"
            ),
            Err(Error::Pkce(pkce::Error::Plain))
        );
        let cases = [
            ("response_type=token&client_id=c", Error::ResponseType),
            (
                "response_type=code%20id_token&client_id=c",
                Error::ResponseType,
            ),
            ("client_id=c", Error::Missing("response_type")),
            (
                "response_type=code&client_id=c&code_challenge_method=S256",
                Error::Missing("code_challenge"),
            ),
            (
                "response_type=code&client_id=c&code_challenge=x&code_challenge_method=plain",
                Error::Pkce(pkce::Error::Plain),
            ),
            (
                "response_type=code&client_id=c&code_challenge=x&code_challenge_method=S256",
                Error::Pkce(pkce::Error::Challenge),
            ),
            (
                "response_type=code&code_challenge_method=S256",
                Error::Missing("client_id"),
            ),
            (
                "response_type=code&client_id=c&request=eyJ",
                Error::RequestObject,
            ),
        ];
        for (query, why) in cases {
            assert_eq!(inline(query), Err(why), "{query}");
        }
        for (rest, why) in [
            ("&response_mode=fragment", Error::ResponseMode),
            ("&response_mode=form_post", Error::ResponseMode),
            (
                "&scope=a%20%20b",
                Error::Scope(crate::scope::Error::Token(1)),
            ),
            ("&state=%0A", Error::Value("state")),
            ("&login_hint=a%0Ab", Error::Value("login_hint")),
            ("&login_hint=a%C2%85b", Error::Value("login_hint")),
            ("&redirect_uri=%2Fcb", Error::Value("redirect_uri")),
            ("&max_age=-1", Error::Value("max_age")),
            ("&prompt=none%20login", Error::Prompt),
            ("&prompt=login%20login", Error::Prompt),
            ("&prompt=create", Error::Prompt),
            ("&client_id=d", Error::Form(crate::form::Error::Repeated)),
        ] {
            assert_eq!(inline(&with(rest)), Err(why), "{rest}");
        }
        assert_eq!(Error::ResponseType.code(), Code::UnsupportedResponseType);
        assert_eq!(
            Error::Scope(crate::scope::Error::Empty).code(),
            Code::InvalidScope
        );
        assert_eq!(Error::RequestObject.code(), Code::RequestNotSupported);
        assert_eq!(Error::Prompt.code(), Code::InvalidRequest);
        assert_eq!(
            Asked::read(b"request_uri=urn%3Ax"),
            Err(Error::Missing("client_id"))
        );
        assert_eq!(
            Asked::read(b"client_id=c&request_uri=%2Fx"),
            Err(Error::Value("request_uri"))
        );
        assert_eq!(
            Asked::read(b"client_id=a%0Ab&request_uri=urn%3Ax"),
            Err(Error::Value("client_id"))
        );
    }

    /// Verifies: REQ-IDENTITY-337. Technique: partition. Oracle: relation.
    /// Every parameter written reads as itself.
    #[test]
    fn every_parameter_reads_as_it_was_written() {
        let request = Request {
            client_id: "c 1".to_owned(),
            redirect_uri: Some("com.example.app:/cb?x=1".to_owned()),
            scope: Some(crate::scope::Scope::read("openid profile").expect("a scope")),
            state: Some("s&=+".to_owned()),
            challenge: Challenge::read(CHALLENGE).expect("a challenge"),
            nonce: Some("n".to_owned()),
            prompt: vec![Prompt::Login, Prompt::Consent, Prompt::SelectAccount],
            max_age: Some(0),
            login_hint: Some("Pers\u{f6}n A".to_owned()),
        };
        let asked = Asked::Inline(request.clone());
        assert_eq!(Asked::read(asked.write().as_bytes()), Ok(asked));
        assert_eq!(inline(&request.write()), Ok(request));
        assert_eq!(
            inline(&format!(
                "response_type=code&client_id=c&code_challenge={CHALLENGE}&code_challenge_method=S256&prompt=none"
            ))
            .map(|request| request.prompt),
            Ok(vec![Prompt::None])
        );
    }

    /// Verifies: REQ-IDENTITY-337. Technique: partition. Oracle: specification, relation.
    /// RFC 9207 sections 2.1, 2.2 and 2.4's responses read and written back,
    /// and the client's check of them; RFC 6749 section 4.1.2's response, which
    /// names no issuer, refused.
    #[test]
    fn a_response_names_its_issuer_and_the_client_holds_it_to_the_one_asked() {
        let granted = Response::read(
            b"code=x1848ZT64p4IirMPT0R-X3141MFPTuBX-VFL_cvaplMH58\
              &state=ZWVlNDBlYzA1NjdkMDNhYjg3ZjUxZjAyNGQzMTM2NzI\
              &iss=https%3A%2F%2Fhonest.as.example",
        )
        .expect("RFC 9207's response");
        assert_eq!(granted.issuer, "https://honest.as.example");
        assert_eq!(
            granted.checked(
                "https://honest.as.example",
                Some("ZWVlNDBlYzA1NjdkMDNhYjg3ZjUxZjAyNGQzMTM2NzI")
            ),
            Ok(&Outcome::Code(Bearer::from(
                "x1848ZT64p4IirMPT0R-X3141MFPTuBX-VFL_cvaplMH58"
            )))
        );
        assert_eq!(
            granted.checked(
                "https://attacker.example",
                Some("ZWVlNDBlYzA1NjdkMDNhYjg3ZjUxZjAyNGQzMTM2NzI")
            ),
            Err(Error::Issuer)
        );
        assert_eq!(
            granted.checked("https://honest.as.example", Some("other")),
            Err(Error::State)
        );
        assert_eq!(
            granted.checked("https://honest.as.example", None),
            Err(Error::State)
        );
        assert_eq!(
            Response::read(granted.write().as_bytes()),
            Ok(granted.clone())
        );
        let refused = Response::read(
            b"error=access_denied&state=N2JjNGJhY2JiZjRhYzA3MGJkMzNmMDE5OWJhZmJhZjA&iss=https%3A%2F%2Fhonest.as.example",
        )
        .expect("RFC 9207's error response");
        assert_eq!(
            refused.outcome,
            Outcome::Refused(error_response::Response::of(Code::AccessDenied))
        );
        assert_eq!(Response::read(refused.write().as_bytes()), Ok(refused));
        assert_eq!(
            Response::read(b"code=SplxlOBeZQQYbYS6WxSbIA&state=xyz"),
            Err(Error::Issuer)
        );
        assert_eq!(
            Response::read(b"state=xyz&iss=a"),
            Err(Error::Missing("code"))
        );
        assert!(matches!(
            Response::read(b"error=nonsense&iss=a"),
            Err(Error::ErrorResponse(_))
        ));
        assert_eq!(
            granted.redirected("https://client.example/cb?a=1"),
            format!("https://client.example/cb?a=1&{}", granted.write())
        );
        assert!(
            granted
                .redirected("https://client.example/cb")
                .starts_with("https://client.example/cb?code=")
        );
    }
}
