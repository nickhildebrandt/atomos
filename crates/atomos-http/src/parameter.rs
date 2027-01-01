// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Parameters and challenges, as a field's value carries them (RFC 9110
//! sections 5.6.4 to 5.6.6, 8.3.1 and 11): a quoted string read and
//! written, the parameters that follow a `;` -- a media type's, read with
//! its type and subtype, a `Content-Disposition`'s -- and the challenges a
//! `WWW-Authenticate` or `Proxy-Authenticate` field lists, each an
//! authentication scheme with a `token68` or parameters of its own. One
//! reader of a quoted string, which the reader of a chunk's extensions
//! finds a quoted string's end by too, so that no two readers of one differ
//! (decision 0336). A message's media type is its one `Content-Type`'s
//! ([`Fields::media_type`]), and a media type read is written back as it
//! reads ([`MediaType::written`]).
//!
//! A parameter's name is compared without regard to case, as both sections
//! say, and one given twice -- in a challenge, which section 11.2 forbids,
//! or in a list of parameters -- is refused: a reader that takes the first
//! and one that takes the last would read two different values from one
//! field. A list's empty elements are passed over, as section 5.6.1 asks a
//! recipient to.

use std::collections::HashSet;
use std::hash::{Hash, Hasher};

use crate::{Fields, grammar};

atomos_error::error! {
    /// Why a field's value holds no parameters or challenges that read, named
    /// by the byte it fails at, the first byte 0.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unreadable {
        /// No token where a name, a scheme or a value belongs.
        #[error("byte {at} begins no token")]
        Token {
            /// The byte.
            at: usize,
        },
        /// A quoted string that does not end, or holds a character it may not.
        #[error("the quoted string at byte {at} does not end, or holds a character it may not")]
        Quoted {
            /// Its opening quote.
            at: usize,
        },
        /// Something other than a comma, a `;` or the end after an element.
        #[error("byte {at} stands where a separator or the end belongs")]
        Separator {
            /// The byte.
            at: usize,
        },
        /// A parameter's name given twice.
        #[error("the parameter {name} is given twice")]
        Twice {
            /// The name, as it was given the second time.
            name: String,
        },
        /// A list of challenges with none in it.
        #[error("the field holds no challenge")]
        Empty,
    }
}

/// A parameter (RFC 9110 sections 5.6.6 and 11.2): its name as it was
/// given, and its value -- a token's, or a quoted string's with its quotes
/// and escapes taken away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parameter {
    /// The name.
    pub name: String,
    /// The value.
    pub value: String,
}

/// A challenge (RFC 9110 section 11.3): its authentication scheme, and a
/// `token68` or parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// The scheme, as it was given.
    pub scheme: String,
    /// The `token68` it carries in place of parameters.
    pub token68: Option<String>,
    /// Its parameters, in the order given, no name twice.
    pub parameters: Vec<Parameter>,
}

impl Challenge {
    /// Whether its scheme is `scheme`, case aside (section 11.1).
    #[must_use]
    pub fn is(&self, scheme: &str) -> bool {
        self.scheme.eq_ignore_ascii_case(scheme)
    }

    /// The value of its parameter `name`, case aside.
    #[must_use]
    pub fn parameter(&self, name: &str) -> Option<&str> {
        self.parameters
            .iter()
            .find(|parameter| parameter.name.eq_ignore_ascii_case(name))
            .map(|parameter| parameter.value.as_str())
    }

    /// It written as a field's value writes it: its scheme, then its
    /// `token68` or its parameters, each value a token where it is one and
    /// a quoted string where not. None where a part cannot be written: a
    /// scheme or name that is no token, a `token68` of other characters,
    /// a value holding a control character.
    #[must_use]
    pub fn written(&self) -> Option<String> {
        let mut written = String::new();
        if !grammar::token(self.scheme.as_bytes()) {
            return None;
        }
        written.push_str(&self.scheme);
        if let Some(token68) = &self.token68 {
            if !self.parameters.is_empty()
                || token68.is_empty()
                || token68_end(token68.as_bytes(), 0) != token68.len()
            {
                return None;
            }
            written.push(' ');
            written.push_str(token68);
            return Some(written);
        }
        for (at, parameter) in self.parameters.iter().enumerate() {
            written.push_str(if at == 0 { " " } else { ", " });
            written_parameter(parameter, &mut written)?;
        }
        Some(written)
    }
}

/// `value` as a quoted string (RFC 9110 section 5.6.4): in quotes, each
/// quote and backslash escaped; none where it holds a control character
/// other than a tab, which no quoted string carries.
#[must_use]
pub fn quote(value: &str) -> Option<String> {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        // Text alone: no control character but a tab (section 5.6.4).
        if character.is_ascii_control() && character != '\t' {
            return None;
        }
        if character == '"' || character == '\\' {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    Some(quoted)
}

/// The parameters `text` lists (RFC 9110 section 5.6.6): `*( OWS ";" OWS
/// [ parameter ] )`, each `name=value`, the value a token or a quoted
/// string -- what follows a media type's subtype.
///
/// # Errors
///
/// [`Unreadable`]: a name or value that does not read, a quoted string
/// that does not end, a separator missing, or a name given twice.
pub fn parameters(text: &str) -> Result<Vec<Parameter>, Unreadable> {
    parameters_from(text, 0)
}

/// [`parameters`] of what `text` holds from its byte `from`, each refusal
/// named by its byte in `text`.
pub(crate) fn parameters_from(text: &str, from: usize) -> Result<Vec<Parameter>, Unreadable> {
    let bytes = text.as_bytes();
    let mut parameters: Vec<Parameter> = Vec::new();
    let mut names = Names::default();
    let mut at = white_end(bytes, from);
    while at < bytes.len() {
        if bytes[at] != b';' {
            return Err(Unreadable::Separator { at });
        }
        at = white_end(bytes, at + 1);
        // An empty parameter: the next `;`, or the end.
        if at == bytes.len() || bytes[at] == b';' {
            continue;
        }
        let (parameter, name, end) = parameter(text, at, false)?.ok_or(Unreadable::Token { at })?;
        names.once(name)?;
        parameters.push(parameter);
        at = white_end(bytes, end);
    }
    Ok(parameters)
}

/// A media type (RFC 9110 section 8.3.1): a top-level type and a subtype,
/// each a token compared without regard to case, and the parameters that
/// follow them, no name twice -- a `Content-Type` field's value, and a
/// multipart body's part's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaType {
    top_level: String,
    subtype: String,
    parameters: Vec<Parameter>,
}

impl MediaType {
    /// The media type `text` names: `type "/" subtype` and its parameters,
    /// no white space before the parameters' first `;` but `OWS`.
    ///
    /// # Errors
    ///
    /// [`Unreadable`]: no token where a type or a subtype belongs, no `/`
    /// between them, or parameters that do not read ([`parameters`]).
    pub fn read(text: &str) -> Result<Self, Unreadable> {
        let bytes = text.as_bytes();
        let top_level_end = token_end(bytes, 0);
        if top_level_end == 0 {
            return Err(Unreadable::Token { at: 0 });
        }
        if bytes.get(top_level_end) != Some(&b'/') {
            return Err(Unreadable::Separator { at: top_level_end });
        }
        let subtype_end = token_end(bytes, top_level_end + 1);
        if subtype_end == top_level_end + 1 {
            return Err(Unreadable::Token { at: subtype_end });
        }
        Ok(Self {
            top_level: text[..top_level_end].to_owned(),
            subtype: text[top_level_end + 1..subtype_end].to_owned(),
            parameters: parameters_from(text, subtype_end)?,
        })
    }

    /// Whether it is `top_level/subtype`, case aside.
    #[must_use]
    pub fn is(&self, top_level: &str, subtype: &str) -> bool {
        self.top_level.eq_ignore_ascii_case(top_level) && self.subtype.eq_ignore_ascii_case(subtype)
    }

    /// Its top-level type, as it was given.
    #[must_use]
    pub fn top_level(&self) -> &str {
        &self.top_level
    }

    /// Its subtype, as it was given.
    #[must_use]
    pub fn subtype(&self) -> &str {
        &self.subtype
    }

    /// Its parameters, in the order given.
    #[must_use]
    pub fn parameters(&self) -> &[Parameter] {
        &self.parameters
    }

    /// The value of its parameter `name`, case aside.
    #[must_use]
    pub fn parameter(&self, name: &str) -> Option<&str> {
        self.parameters
            .iter()
            .find(|parameter| parameter.name.eq_ignore_ascii_case(name))
            .map(|parameter| parameter.value.as_str())
    }

    /// The media type written as a field's value: type, `/`, subtype and
    /// its parameters ([`parameter_list`]); none where the type or the
    /// subtype is no token, or a parameter cannot be written.
    #[must_use]
    pub fn written(&self) -> Option<String> {
        if !grammar::token(self.top_level.as_bytes()) || !grammar::token(self.subtype.as_bytes()) {
            return None;
        }
        Some(format!(
            "{}/{}{}",
            self.top_level,
            self.subtype,
            parameter_list(&self.parameters)?
        ))
    }
}

impl Fields {
    /// The media type of the content (RFC 9110 section 8.3): the one
    /// `Content-Type`'s value read by [`MediaType::read`]. None where there
    /// is no such field, where there are two -- the field is a singleton,
    /// and two recipients could each take another -- or where its value is
    /// no media type.
    #[must_use]
    pub fn media_type(&self) -> Option<MediaType> {
        if self.count("Content-Type") != 1 {
            return None;
        }
        MediaType::read(self.text("Content-Type")?).ok()
    }
}

/// `parameters` written as a field's value writes them after its first
/// part: each `;name=value`, a value a token where it is one and a quoted
/// string where not; none where a name is no token or a value holds a
/// control character.
#[must_use]
pub fn parameter_list(parameters: &[Parameter]) -> Option<String> {
    let mut written = String::new();
    for parameter in parameters {
        written.push(';');
        written_parameter(parameter, &mut written)?;
    }
    Some(written)
}

/// The challenges `text`, a `WWW-Authenticate` or `Proxy-Authenticate`
/// field's value, lists (RFC 9110 section 11.6.1): one or more, each a
/// scheme followed by a `token68` or by parameters, the list's empty
/// elements passed over.
///
/// # Errors
///
/// [`Unreadable`]: a scheme, name or value that does not read, a quoted
/// string that does not end, a separator missing, a name given twice in
/// one challenge, or no challenge at all.
pub fn challenges(text: &str) -> Result<Vec<Challenge>, Unreadable> {
    let bytes = text.as_bytes();
    let mut challenges: Vec<Challenge> = Vec::new();
    let mut at = separators_end(bytes, 0);
    while at < bytes.len() {
        let scheme_end = token_end(bytes, at);
        if scheme_end == at {
            return Err(Unreadable::Token { at });
        }
        let mut challenge = Challenge {
            scheme: text[at..scheme_end].to_owned(),
            token68: None,
            parameters: Vec::new(),
        };
        at = scheme_end;
        // One space or more before what the scheme carries.
        let carried = spaces_end(bytes, at);
        if carried > at && carried < bytes.len() && bytes[carried] != b',' {
            // A parameter begins with a token; a `token68` may begin with
            // a `+` or `/`, which no token holds.
            let first = if token_end(bytes, carried) > carried {
                parameter(text, carried, true)?
            } else {
                None
            };
            if let Some((parameter, name, end)) = first {
                let mut names = Names::default();
                names.once(name)?;
                challenge.parameters.push(parameter);
                at = auth_parameters(text, end, &mut challenge, &mut names)?;
            } else {
                let end = token68_end(bytes, carried);
                if end == carried {
                    return Err(Unreadable::Token { at: carried });
                }
                challenge.token68 = Some(text[carried..end].to_owned());
                at = element_end(bytes, end)?;
            }
        } else {
            at = element_end(bytes, at)?;
        }
        challenges.push(challenge);
        at = separators_end(bytes, at);
    }
    if challenges.is_empty() {
        return Err(Unreadable::Empty);
    }
    Ok(challenges)
}

/// The challenges `challenges` written as one field's value, a comma and a
/// space between two; none where one cannot be written
/// ([`Challenge::written`]).
#[must_use]
pub fn challenge_list(challenges: &[Challenge]) -> Option<String> {
    let written: Option<Vec<String>> = challenges.iter().map(Challenge::written).collect();
    Some(written?.join(", "))
}

/// The parameters after the first of `challenge`'s, which ended at `at`:
/// each after a comma, until the element that begins the next challenge --
/// a token that no `=` follows -- or the end, each name among the
/// challenge's `names`. Where they end.
fn auth_parameters<'text>(
    text: &'text str,
    mut at: usize,
    challenge: &mut Challenge,
    names: &mut Names<'text>,
) -> Result<usize, Unreadable> {
    let bytes = text.as_bytes();
    loop {
        at = element_end(bytes, at)?;
        let next = separators_end(bytes, at);
        if next == bytes.len() {
            return Ok(next);
        }
        let Some((parameter, name, end)) = parameter(text, next, true)? else {
            // The next challenge's scheme.
            return Ok(at);
        };
        names.once(name)?;
        challenge.parameters.push(parameter);
        at = end;
    }
}

/// The parameter that begins at `at` -- a token, `=` and a value, a token
/// or a quoted string --, its name as `text` spells it, and where it ends;
/// none where no `=` follows the
/// token, or, in a challenge, where no value follows the `=` (a
/// `token68` may end in `=`). White space stands
/// around the `=` where `spaced` says so (`BWS`, section 11.2); a list of
/// parameters writes none there (section 5.6.6).
fn parameter(
    text: &str,
    at: usize,
    spaced: bool,
) -> Result<Option<(Parameter, &str, usize)>, Unreadable> {
    let bytes = text.as_bytes();
    let name_end = token_end(bytes, at);
    if name_end == at {
        return Err(Unreadable::Token { at });
    }
    let skip = |from: usize| if spaced { white_end(bytes, from) } else { from };
    let equals = skip(name_end);
    if bytes.get(equals) != Some(&b'=') {
        return Ok(None);
    }
    let value_at = skip(equals + 1);
    let spelt = &text[at..name_end];
    let name = spelt.to_owned();
    match bytes.get(value_at) {
        Some(b'"') => {
            let (value, end) = unquoted(text, value_at)?;
            Ok(Some((Parameter { name, value }, spelt, end)))
        }
        Some(&byte) if grammar::tchar(byte) => {
            let end = token_end(bytes, value_at);
            Ok(Some((
                Parameter {
                    name,
                    value: text[value_at..end].to_owned(),
                },
                spelt,
                end,
            )))
        }
        // A `token68` ending in `=`, where a challenge's may stand.
        _ if spaced => Ok(None),
        _ => Err(Unreadable::Token { at: value_at }),
    }
}

/// How many names a list's first are judged by a scan of those before
/// them, before every name is kept in a set: the fields a list is read
/// from carry one to three parameters as a rule (a media type's `charset`,
/// a registry's `realm`, `service` and `scope`), and a scan of so few
/// allocates nothing and costs a constant per name.
const SCANNED: usize = 8;

/// The names of a list's parameters read so far, as `text` spells them:
/// the first [`SCANNED`] in order, each looked for by a scan of those
/// before it; from the next on, every one in a set, looked up once -- so
/// that a list of n parameters is judged in time linear in n, never by a
/// scan of every name before it, and the common short list without an
/// allocation.
#[derive(Default)]
struct Names<'text> {
    /// The first names, `count` of them.
    first: [&'text str; SCANNED],
    /// How many of `first` are names.
    count: usize,
    /// Every name once there were more than [`SCANNED`], case aside.
    set: HashSet<Folded<'text>>,
}

impl<'text> Names<'text> {
    /// `name` taken among them; refused where it was, case aside.
    fn once(&mut self, name: &'text str) -> Result<(), Unreadable> {
        let repeated = if self.count < SCANNED {
            let repeated = self.first[..self.count]
                .iter()
                .any(|before| before.eq_ignore_ascii_case(name));
            self.first[self.count] = name;
            self.count += 1;
            repeated
        } else {
            if self.set.is_empty() {
                self.set.extend(self.first.map(Folded));
            }
            !self.set.insert(Folded(name))
        };
        if repeated {
            Err(Unreadable::Twice {
                name: name.to_owned(),
            })
        } else {
            Ok(())
        }
    }
}

/// A parameter's name as its list spells it, equal to another and hashed
/// the same, case aside: a name is a token, so ASCII, and its ASCII lower
/// case is its case folded.
#[derive(Clone, Copy)]
struct Folded<'text>(&'text str);

impl PartialEq for Folded<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}

impl Eq for Folded<'_> {}

impl Hash for Folded<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for byte in self.0.bytes() {
            state.write_u8(byte.to_ascii_lowercase());
        }
        // An end no token holds, so that no name's bytes are another's
        // first ones (as `str`'s own hash does).
        state.write_u8(0xff);
    }
}

/// `parameter` written onto `written` as `name=value`.
fn written_parameter(parameter: &Parameter, written: &mut String) -> Option<()> {
    if !grammar::token(parameter.name.as_bytes()) {
        return None;
    }
    written.push_str(&parameter.name);
    written.push('=');
    if grammar::token(parameter.value.as_bytes()) {
        written.push_str(&parameter.value);
    } else {
        written.push_str(&quote(&parameter.value)?);
    }
    Some(())
}

/// The value of the quoted string whose opening quote stands at `at` in
/// `text`, its escapes taken away, and where it ends.
fn unquoted(text: &str, at: usize) -> Result<(String, usize), Unreadable> {
    let bytes = text.as_bytes();
    let refused = Unreadable::Quoted { at };
    let rest = bytes
        .get(at + 1..)
        .and_then(quoted_end)
        .ok_or(refused.clone())?;
    let end = bytes.len() - rest.len();
    // Between the quotes, both ASCII: on characters' bounds.
    let inner = text.get(at + 1..end - 1).ok_or(refused)?;
    let mut value = String::with_capacity(inner.len());
    let mut escaped = false;
    for character in inner.chars() {
        if !escaped && character == '\\' {
            escaped = true;
        } else {
            value.push(character);
            escaped = false;
        }
    }
    Ok((value, end))
}

/// What follows the quoted string whose opening quote `bytes` follow
/// (RFC 9110 section 5.6.4): none where it does not close, or holds a
/// byte it may not.
pub(crate) fn quoted_end(bytes: &[u8]) -> Option<&[u8]> {
    let mut at = 0;
    loop {
        match *bytes.get(at)? {
            b'"' => return Some(&bytes[at + 1..]),
            b'\\' => {
                let escaped = *bytes.get(at + 1)?;
                if !grammar::text(escaped) {
                    return None;
                }
                at += 2;
            }
            byte if grammar::text(byte) => at += 1,
            _ => return None,
        }
    }
}

/// Where the token that begins at `at` ends: `at` itself where none does.
pub(crate) fn token_end(bytes: &[u8], at: usize) -> usize {
    at + bytes
        .get(at..)
        .unwrap_or_default()
        .iter()
        .take_while(|&&byte| grammar::tchar(byte))
        .count()
}

/// Where the `token68` that begins at `at` ends (section 11.2): letters,
/// digits and `-._~+/`, then `=` as often as it stands.
fn token68_end(bytes: &[u8], at: usize) -> usize {
    let rest = bytes.get(at..).unwrap_or_default();
    let body = rest
        .iter()
        .take_while(|&&byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte))
        .count();
    if body == 0 {
        return at;
    }
    let padding = rest[body..]
        .iter()
        .take_while(|&&byte| byte == b'=')
        .count();
    at + body + padding
}

/// Where the white space (`OWS`) that begins at `at` ends.
pub(crate) fn white_end(bytes: &[u8], at: usize) -> usize {
    at + bytes
        .get(at..)
        .unwrap_or_default()
        .iter()
        .take_while(|&&byte| grammar::white(byte))
        .count()
}

/// Where the spaces that begin at `at` end (`1*SP`, section 11.3).
fn spaces_end(bytes: &[u8], at: usize) -> usize {
    at + bytes
        .get(at..)
        .unwrap_or_default()
        .iter()
        .take_while(|&&byte| byte == b' ')
        .count()
}

/// Where the commas and the white space around them that begin at `at`
/// end: a list's separators and its empty elements (section 5.6.1).
fn separators_end(bytes: &[u8], at: usize) -> usize {
    at + bytes
        .get(at..)
        .unwrap_or_default()
        .iter()
        .take_while(|&&byte| byte == b',' || grammar::white(byte))
        .count()
}

/// `at`, after an element, where white space and then a comma or the end
/// follow it.
fn element_end(bytes: &[u8], at: usize) -> Result<usize, Unreadable> {
    let after = white_end(bytes, at);
    match bytes.get(after) {
        None | Some(b',') => Ok(after),
        Some(_) => Err(Unreadable::Separator { at: after }),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Challenge, MediaType, Names, Parameter, SCANNED, Unreadable, challenge_list, challenges,
        parameter_list, parameters, quote,
    };
    use crate::Fields;

    fn parameter(name: &str, value: &str) -> Parameter {
        Parameter {
            name: name.to_owned(),
            value: value.to_owned(),
        }
    }

    // RFC 9110 section 11.6.1's own example -- two challenges in one field,
    // the second with three parameters, one a token and one a quoted string
    // with escaped quotes.
    /// Verifies: REQ-HTTP-28. Technique: syntax. Oracle: specification.
    #[test]
    fn the_specification_s_two_challenges_are_read_as_it_reads_them() {
        let read = challenges(
            r#"Basic realm="simple", Newauth realm="apps", type=1, title="Login to \"apps\"""#,
        )
        .expect("read");
        assert_eq!(
            read,
            [
                Challenge {
                    scheme: "Basic".to_owned(),
                    token68: None,
                    parameters: vec![parameter("realm", "simple")],
                },
                Challenge {
                    scheme: "Newauth".to_owned(),
                    token68: None,
                    parameters: vec![
                        parameter("realm", "apps"),
                        parameter("type", "1"),
                        parameter("title", r#"Login to "apps""#),
                    ],
                },
            ]
        );
        assert!(read[1].is("NEWAUTH"));
        assert_eq!(read[1].parameter("Title"), Some(r#"Login to "apps""#));
        assert_eq!(read[1].parameter("charset"), None);
    }

    // A challenge carries a `token68`, or parameters, or nothing; white
    // space stands around a parameter's `=` and a list's commas, and empty
    // elements are passed over (sections 5.6.1, 11.2).
    /// Verifies: REQ-HTTP-28. Technique: partition. Oracle: specification.
    #[test]
    fn a_scheme_carries_a_token68_parameters_or_nothing() {
        let read =
            challenges(", Negotiate YWJj==,, Bearer realm = \"r\" ,scope=a , Basic").expect("read");
        assert_eq!(read.len(), 3);
        assert_eq!(read[0].token68.as_deref(), Some("YWJj=="));
        assert_eq!(read[0].parameters, []);
        assert_eq!(
            read[1].parameters,
            [parameter("realm", "r"), parameter("scope", "a")]
        );
        assert_eq!(read[2].scheme, "Basic");
        assert_eq!(read[2].token68, None);
        let padded = challenges("Negotiate abc=").expect("a token68 that ends in =");
        assert_eq!(padded[0].token68.as_deref(), Some("abc="));
    }

    // A challenge's parameter given twice, case aside, is refused (section
    // 11.2); one name in two challenges is no repeat.
    /// Verifies: REQ-HTTP-28. Technique: boundary. Oracle: specification.
    #[test]
    fn a_parameter_given_twice_in_a_challenge_is_refused() {
        assert_eq!(
            challenges(r#"Bearer realm="a", Realm="b""#),
            Err(Unreadable::Twice {
                name: "Realm".to_owned()
            })
        );
        assert_eq!(
            challenges(r#"Basic realm="a", Bearer realm="b""#)
                .expect("one each")
                .len(),
            2
        );
        assert_eq!(
            parameters(";charset=utf-8;CHARSET=latin1"),
            Err(Unreadable::Twice {
                name: "CHARSET".to_owned()
            })
        );
    }

    // What is no list of challenges is refused, by the byte it fails at and
    // why.
    /// Verifies: REQ-HTTP-28. Technique: partition, syntax. Oracle: specification.
    #[test]
    fn what_reads_as_no_challenge_is_refused_where_it_fails() {
        for (text, refused) in [
            ("", Unreadable::Empty),
            (" , ,", Unreadable::Empty),
            ("\"Basic\"", Unreadable::Token { at: 0 }),
            (r#"Bearer realm="never"#, Unreadable::Quoted { at: 13 }),
            (r#"Bearer realm="a"b"#, Unreadable::Separator { at: 16 }),
            ("Bearer realm=YWJj=", Unreadable::Separator { at: 17 }),
            ("Bearer realm=\"a\x01\"", Unreadable::Quoted { at: 13 }),
            ("Negotiate ab cd", Unreadable::Separator { at: 13 }),
            ("Bearer \"x\"", Unreadable::Token { at: 7 }),
            (r#"Bearer realm="r", "x""#, Unreadable::Token { at: 18 }),
        ] {
            assert_eq!(challenges(text), Err(refused.clone()), "{text:?}");
        }
    }

    // Section 5.6.6's parameters -- `;` before each, white space around the
    // `;` alone, empty parameters passed over.
    /// Verifies: REQ-HTTP-28. Technique: partition, syntax. Oracle: specification.
    #[test]
    fn a_list_of_parameters_is_read_as_its_grammar_says() {
        assert_eq!(
            parameters(r#" ; charset="utf-8" ;; q=0.5;"#).expect("read"),
            [parameter("charset", "utf-8"), parameter("q", "0.5")]
        );
        assert_eq!(parameters("").expect("none"), []);
        assert_eq!(
            parameters("charset=utf-8"),
            Err(Unreadable::Separator { at: 0 })
        );
        assert_eq!(
            parameters(";charset = utf-8"),
            Err(Unreadable::Token { at: 1 })
        );
        assert_eq!(
            parameters(";charset=\"utf-8"),
            Err(Unreadable::Quoted { at: 9 })
        );
        // A name that is no token, and an `=` that no value follows: a
        // list's parameter has a value, where a challenge's `token68` may
        // end in `=`.
        assert_eq!(parameters(";\"q\"=1"), Err(Unreadable::Token { at: 1 }));
        assert_eq!(parameters(";q="), Err(Unreadable::Token { at: 3 }));
        assert_eq!(parameters(";q=;"), Err(Unreadable::Token { at: 3 }));
    }

    // What is written reads back as itself -- a value a token bare, any
    // other quoted with its quotes and backslashes escaped -- and what
    // cannot be written is not.
    /// Verifies: REQ-HTTP-28. Technique: partition. Oracle: relation (a round trip).
    #[test]
    fn what_is_written_reads_back_and_what_cannot_be_is_not_written() {
        assert_eq!(quote(r#"a "b" \c"#).as_deref(), Some(r#""a \"b\" \\c""#));
        assert_eq!(
            quote("tab\tand caf\u{e9}").as_deref(),
            Some("\"tab\tand caf\u{e9}\"")
        );
        assert_eq!(quote("line\nfeed"), None);
        let written = vec![
            Challenge {
                scheme: "Bearer".to_owned(),
                token68: None,
                parameters: vec![
                    parameter("realm", "https://auth.example/token"),
                    parameter("scope", "repository:a:pull,repository:b:pull"),
                ],
            },
            Challenge {
                scheme: "Negotiate".to_owned(),
                token68: Some("YWJj==".to_owned()),
                parameters: Vec::new(),
            },
        ];
        let text = challenge_list(&written).expect("written");
        assert_eq!(
            text,
            r#"Bearer realm="https://auth.example/token", scope="repository:a:pull,repository:b:pull", Negotiate YWJj=="#
        );
        assert_eq!(challenges(&text).expect("read back"), written);
        let list = [parameter("charset", "utf-8"), parameter("name", "a b")];
        let text = parameter_list(&list).expect("written");
        assert_eq!(text, r#";charset=utf-8;name="a b""#);
        assert_eq!(parameters(&text).expect("read back"), list);
        let unwritable = Challenge {
            scheme: "Bad Scheme".to_owned(),
            token68: None,
            parameters: Vec::new(),
        };
        assert_eq!(unwritable.written(), None);
        let both = Challenge {
            scheme: "Negotiate".to_owned(),
            token68: Some("abc".to_owned()),
            parameters: vec![parameter("a", "b")],
        };
        assert_eq!(both.written(), None);
        assert_eq!(parameter_list(&[parameter("a", "\u{7f}")]), None);
        assert_eq!(parameter_list(&[parameter("a b", "c")]), None);
    }

    // Requirement: a media type is `type "/" subtype` and its parameters
    // (RFC 9110 section 8.3.1), the type and subtype compared without
    // regard to case and the parameters aside. Technique: partition of a
    // type's forms, and its near misses. Oracle: the specification's
    // grammar.
    #[test]
    fn a_media_type_is_read_and_named_as_its_grammar_says() {
        for (text, jose) in [
            ("Application/JOSE+JSON", true),
            ("application/jose+json; charset=utf-8", true),
            ("application/jose+json ;x=y", true),
            ("application/jose+json;", true),
            ("application/json", false),
            ("application/jose", false),
            ("application/jose+jsonx", false),
        ] {
            let read = MediaType::read(text).expect(text);
            assert_eq!(read.is("application", "jose+json"), jose, "{text}");
        }
        assert_eq!(
            MediaType::read(r#"text/plain; charset="utf-8""#).expect("read"),
            MediaType {
                top_level: "text".to_owned(),
                subtype: "plain".to_owned(),
                parameters: vec![parameter("charset", "utf-8")],
            }
        );
    }

    // Requirement: what is no media type is refused, by the byte it fails
    // at. Technique: partition of the ways a value fails. Oracle: the
    // specification's grammar.
    #[test]
    fn what_reads_as_no_media_type_is_refused_where_it_fails() {
        for (text, refused) in [
            ("", Unreadable::Token { at: 0 }),
            (" text/plain", Unreadable::Token { at: 0 }),
            ("/plain", Unreadable::Token { at: 0 }),
            ("text", Unreadable::Separator { at: 4 }),
            ("text /plain", Unreadable::Separator { at: 4 }),
            ("text/", Unreadable::Token { at: 5 }),
            ("text/ plain", Unreadable::Token { at: 5 }),
            ("text/plain x", Unreadable::Separator { at: 11 }),
            ("text/plain;q=", Unreadable::Token { at: 13 }),
            (
                "text/plain;a=1;A=2",
                Unreadable::Twice {
                    name: "A".to_owned(),
                },
            ),
        ] {
            assert_eq!(MediaType::read(text), Err(refused.clone()), "{text:?}");
        }
    }

    // Requirement: a media type is written as it reads back, and one whose
    // type or subtype is no token, or whose parameter cannot be written,
    // is not written. Technique: partition. Oracle: the reader.
    #[test]
    fn a_media_type_is_written_as_it_reads_back() {
        let media = MediaType {
            top_level: "multipart".to_owned(),
            subtype: "form-data".to_owned(),
            parameters: vec![parameter("boundary", "a b")],
        };
        let written = media.written().expect("written");
        assert_eq!(written, r#"multipart/form-data;boundary="a b""#);
        assert_eq!(MediaType::read(&written), Ok(media.clone()));
        for unwritable in [
            MediaType {
                top_level: "multi part".to_owned(),
                ..media.clone()
            },
            MediaType {
                subtype: String::new(),
                ..media.clone()
            },
            MediaType {
                parameters: vec![parameter("a", "\u{7f}")],
                ..media
            },
        ] {
            assert_eq!(unwritable.written(), None, "{unwritable:?}");
        }
    }

    // Requirement: a message's media type is its one `Content-Type`'s
    // (RFC 9110 section 8.3): none where it has none, where it says one
    // twice -- a singleton given twice, which two recipients could each
    // read as another -- or where the value is no media type. Technique:
    // partition of the field's count and value. Oracle: the specification.
    #[test]
    fn a_media_type_is_the_one_content_type_s() {
        let one = Fields::default()
            .with("content-type", "Application/JOSE+JSON; charset=utf-8")
            .expect("a field");
        let read = one.media_type().expect("a media type");
        assert!(read.is("application", "jose+json"));
        assert_eq!(read.parameters().len(), 1);
        assert_eq!(Fields::default().media_type(), None);
        let twice = one
            .clone()
            .with("Content-Type", "application/jose+json")
            .expect("fields");
        assert_eq!(twice.media_type(), None);
        for unread in [&b"application"[..], b"application/jose+json x", b"\xff"] {
            let fields = Fields::default()
                .with("Content-Type", unread)
                .expect("a field");
            assert_eq!(fields.media_type(), None, "{unread:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        // Requirement: every media type that can be written reads back as
        // itself. Technique: random tokens and values. Oracle: the reader
        // and the writer, each other's.
        #[test]
        fn a_written_media_type_reads_back_as_itself(
            top_level in "[!#$%&'*+.^_`|~0-9A-Za-z-]{1,8}",
            subtype in "[!#$%&'*+.^_`|~0-9A-Za-z-]{1,8}",
            values in proptest::collection::vec("[ -~\t]{0,8}", 0..4),
        ) {
            let parameters = values
                .into_iter()
                .enumerate()
                .map(|(index, value)| parameter(&format!("p{index}"), &value))
                .collect();
            let media = MediaType { top_level, subtype, parameters };
            let written = media.written().expect("a token type and text values are written");
            prop_assert_eq!(MediaType::read(&written), Ok(media), "{}", written);
        }
    }

    /// Verifies: REQ-HTTP-29. Technique: boundary. Oracle: invariant (the
    /// set is empty up to its bound and holds every name past it).
    ///
    /// Boundary of the names judged by a scan: up to [`SCANNED`] names no
    /// set is built, so the short list allocates nothing for its names;
    /// the next name moves them all into the set; a repeat, case aside, is
    /// refused on either side of the bound.
    #[test]
    fn a_short_list_s_names_are_judged_without_a_set_and_a_long_one_s_in_one() {
        let spelt: Vec<String> = (0..=SCANNED).map(|at| format!("Name{at}")).collect();
        let mut names = Names::default();
        for name in &spelt[..3] {
            assert_eq!(names.once(name), Ok(()));
        }
        assert_eq!(
            names.once("nAmE1"),
            Err(Unreadable::Twice {
                name: "nAmE1".to_owned()
            })
        );
        assert_eq!(names.set.capacity(), 0);
        let mut names = Names::default();
        for name in &spelt[..SCANNED] {
            assert_eq!(names.once(name), Ok(()));
        }
        assert_eq!(names.set.capacity(), 0);
        assert_eq!(
            names.once("NAME0"),
            Err(Unreadable::Twice {
                name: "NAME0".to_owned()
            })
        );
        let mut names = Names::default();
        for name in &spelt {
            assert_eq!(names.once(name), Ok(()));
        }
        assert_eq!(names.set.len(), SCANNED + 1);
        for repeat in ["name0", "NAME8"] {
            assert_eq!(
                names.once(repeat),
                Err(Unreadable::Twice {
                    name: repeat.to_owned()
                })
            );
        }
    }
}
