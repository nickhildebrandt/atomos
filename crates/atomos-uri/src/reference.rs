// SPDX-License-Identifier: MIT OR Apache-2.0

//! A URI reference (RFC 3986 section 4.1): read by the grammar of the RFC's
//! appendix A, its authority by atomos-uri's one reader ([`Authority`]),
//! written back by its section 5.3, resolved against a base by its section
//! 5.2, and normalised by its section 6.2.2.
//!
//! A reference is a URI -- `scheme ":" hier-part [ "?" query ] [ "#"
//! fragment ]` -- or a relative reference, the same without its scheme,
//! whose first segment then holds no `:` lest it read as one. Its scheme,
//! case-insensitive, is kept in lower case (section 3.1) and its authority
//! canonical; its path, query and fragment are kept as they were written,
//! escapes and case included: what normalising them would do (section
//! 6.2.2) changes what some readers take a reference to mean, and is the
//! caller's to ask for ([`Reference::normalised`]).

use std::fmt;

use crate::authority::Authority;
use crate::error::{Component, Error, Fault};
use crate::grammar;
use crate::query::Query;

/// A URI reference, read strictly: each component within its grammar.
///
/// ```
/// use atomos_uri::Reference;
///
/// let read = Reference::read("https://user@Example.com:8443/a/b?c=d#e")?;
/// assert_eq!(read.scheme(), Some("https"));
/// let authority = read.authority().expect("an authority");
/// assert_eq!(authority.host().map(ToString::to_string).as_deref(), Some("example.com"));
/// assert_eq!((authority.userinfo(), authority.port()), (Some("user"), Some(8443)));
/// assert_eq!(read.path(), "/a/b");
/// assert_eq!(read.query(), Some("c=d"));
/// assert_eq!(read.fragment(), Some("e"));
/// assert_eq!(read.said(), "https://example.com:8443/a/b");
/// # Ok::<(), atomos_uri::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Reference {
    scheme: Option<String>,
    authority: Option<Authority>,
    path: String,
    query: Option<String>,
    fragment: Option<String>,
}

/// Whether [`Reference::normalised`] takes a path that holds a segment's
/// parameter, `;` (RFC 3986 section 3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parameters {
    /// A `;` is a byte of its segment, as RFC 3986 reads it.
    Kept,
    /// A `;` is refused: a server behind that reads a parameter off its
    /// segment (a servlet container's `;jsessionid`) is asked another path
    /// than the one judged.
    Refused,
}

impl Reference {
    /// `text` read as a URI reference.
    ///
    /// # Errors
    ///
    /// [`Error`], naming the first fault and the byte it stands at.
    pub fn read(text: &str) -> Result<Self, Error> {
        let (mut reference, userinfo) = Self::read_apart(text)?;
        if let (Some(authority), Some(userinfo)) = (&mut reference.authority, userinfo) {
            authority.userinfo = Some(userinfo.to_owned());
        }
        Ok(reference)
    }

    /// `text` read as a URI reference, its authority's user information
    /// handed back apart, as the part of `text` it is, and kept nowhere
    /// else: credentials, a secret, are copied by no reader on their way to
    /// the box that wipes them.
    ///
    /// ```
    /// use atomos_uri::Reference;
    ///
    /// let (read, userinfo) = Reference::read_apart("http://user:p%40ss@proxy:3128")?;
    /// assert_eq!(userinfo, Some("user:p%40ss"));
    /// assert_eq!(read.to_string(), "http://proxy:3128");
    /// # Ok::<(), atomos_uri::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error`], naming the first fault and the byte it stands at.
    pub fn read_apart(text: &str) -> Result<(Self, Option<&str>), Error> {
        let (rest, fragment) = match text.split_once('#') {
            Some((rest, fragment)) => (
                rest,
                Some(grammar::checked(
                    fragment,
                    rest.len() + 1,
                    Component::Fragment,
                    grammar::query_byte,
                )?),
            ),
            None => (text, None),
        };
        let (rest, query) = match rest.split_once('?') {
            Some((rest, query)) => (
                rest,
                Some(grammar::checked(
                    query,
                    rest.len() + 1,
                    Component::Query,
                    grammar::query_byte,
                )?),
            ),
            None => (rest, None),
        };
        // A `:` before any `/` ends a scheme; a relative reference's first
        // segment holds none (section 4.2).
        let (scheme, hierarchy, at) = match rest.split_once(':') {
            Some((scheme, hierarchy)) if !scheme.contains('/') => {
                (Some(grammar::scheme(scheme)?), hierarchy, scheme.len() + 1)
            }
            _ => (None, rest, 0),
        };
        let (authority, userinfo, path, at) = match hierarchy.strip_prefix("//") {
            Some(after) => {
                let (authority, path) = after.split_at(after.find('/').unwrap_or(after.len()));
                let (read, userinfo) = Authority::read_apart_at(authority, at + 2)?;
                (Some(read), userinfo, path, at + 2 + authority.len())
            }
            None => (None, None, hierarchy, at),
        };
        let path = grammar::checked(path, at, Component::Path, grammar::path_byte)?;
        Ok((
            Self {
                scheme,
                authority,
                path: path.to_owned(),
                query: query.map(str::to_owned),
                fragment: fragment.map(str::to_owned),
            },
            userinfo,
        ))
    }

    /// Its scheme, in lower case: none for a relative reference.
    #[must_use]
    pub fn scheme(&self) -> Option<&str> {
        self.scheme.as_deref()
    }

    /// Its authority, where it has one.
    #[must_use]
    pub fn authority(&self) -> Option<&Authority> {
        self.authority.as_ref()
    }

    /// Its path, perhaps empty.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Its query, without its `?`, where it has one.
    #[must_use]
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    /// Its fragment, without its `#`, where it has one.
    #[must_use]
    pub fn fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }

    /// The bytes its components take beside it: each one's text, with the
    /// room beyond it, an authority's user information and host among
    /// them. A holder counts what it holds by it.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        let authority = self.authority.as_ref().map_or(0, Authority::held_bytes);
        [&self.scheme, &self.query, &self.fragment]
            .into_iter()
            .flatten()
            .map(String::capacity)
            .fold(
                self.path.capacity().saturating_add(authority),
                usize::saturating_add,
            )
    }

    /// The reference with the names and values of `pairs` after its own
    /// query's, as it was written, a `&` between, and without its
    /// fragment, which no request sends: an address asked with what a
    /// caller adds to it, a token service's with what a challenge names.
    #[must_use]
    pub fn with_pairs(&self, pairs: &Query) -> Self {
        let added = pairs.to_string();
        let query = match self.query.as_deref() {
            _ if added.is_empty() => self.query.clone(),
            Some(own) if !own.is_empty() => Some(format!("{own}&{added}")),
            _ => Some(added),
        };
        Self {
            query,
            fragment: None,
            ..self.clone()
        }
    }

    /// Its path and query as an HTTP request asks for them (RFC 9112
    /// section 3.2.1's origin form): `/` where its path is empty.
    #[must_use]
    pub fn origin_form(&self) -> String {
        let path = if self.path.is_empty() {
            "/"
        } else {
            &self.path
        };
        match &self.query {
            Some(query) => format!("{path}?{query}"),
            None => path.to_owned(),
        }
    }

    /// The reference as a refusal or a log line names it: its scheme,
    /// authority and path, without the authority's user information, the
    /// query and the fragment, which may carry a password, a token or a
    /// signature.
    ///
    /// ```
    /// use atomos_uri::Reference;
    ///
    /// let read = Reference::read("https://u:secret@h/a?token=t#access_token=x")?;
    /// assert_eq!(read.said(), "https://h/a");
    /// # Ok::<(), atomos_uri::Error>(())
    /// ```
    #[must_use]
    pub fn said(&self) -> String {
        Self {
            authority: self.authority.as_ref().map(Authority::without_userinfo),
            query: None,
            fragment: None,
            ..self.clone()
        }
        .to_string()
    }

    /// `reference` resolved against this reference as its base, strictly
    /// as section 5.2.2 says: a reference with a scheme is its own target,
    /// its dot segments removed; any other takes what it lacks of its
    /// scheme, authority, path and query from the base, a relative path
    /// merged with the base's (section 5.2.3) and its dot segments removed
    /// (section 5.2.4). A target with no authority whose path would begin
    /// with `//` -- which would read as one -- keeps `/.` before it, as the
    /// WHATWG URL standard writes such a path; RFC 3986 leaves the case
    /// open.
    ///
    /// None where this reference has no scheme: a base is a URI (section
    /// 5.1). The base's fragment is never taken.
    ///
    /// ```
    /// use atomos_uri::Reference;
    ///
    /// let base = Reference::read("http://a/b/c/d;p?q")?;
    /// let resolved = |text: &str| -> Result<Option<String>, atomos_uri::Error> {
    ///     Ok(base.resolve(&Reference::read(text)?).map(|to| to.to_string()))
    /// };
    /// assert_eq!(resolved("g;x?y#s")?.as_deref(), Some("http://a/b/c/g;x?y#s"));
    /// assert_eq!(resolved("../../../g")?.as_deref(), Some("http://a/g"));
    /// assert_eq!(Reference::read("/b")?.resolve(&Reference::read("c")?), None);
    /// # Ok::<(), atomos_uri::Error>(())
    /// ```
    #[must_use]
    pub fn resolve(&self, reference: &Self) -> Option<Self> {
        let scheme = self.scheme.clone()?;
        let target = if reference.scheme.is_some() {
            Self {
                path: without_dot_segments(&reference.path),
                ..reference.clone()
            }
        } else if reference.authority.is_some() {
            Self {
                scheme: Some(scheme),
                path: without_dot_segments(&reference.path),
                ..reference.clone()
            }
        } else if reference.path.is_empty() {
            Self {
                scheme: Some(scheme),
                authority: self.authority.clone(),
                path: self.path.clone(),
                query: reference.query.clone().or_else(|| self.query.clone()),
                fragment: reference.fragment.clone(),
            }
        } else {
            let path = if reference.path.starts_with('/') {
                without_dot_segments(&reference.path)
            } else {
                without_dot_segments(&self.merged(&reference.path))
            };
            Self {
                scheme: Some(scheme),
                authority: self.authority.clone(),
                path,
                query: reference.query.clone(),
                fragment: reference.fragment.clone(),
            }
        };
        Some(target.guarded())
    }

    /// The reference normalised as RFC 3986 section 6.2.2 says, so that
    /// two spellings of one resource compare equal: its scheme and host in
    /// lower case (as read), every escape of an unreserved character
    /// decoded and every other escape's digits in upper case (section
    /// 6.2.2.2), and the dot segments of a path that is not relative
    /// removed (section 6.2.2.3). A relative path keeps its dot segments,
    /// which only resolution against a base gives a meaning.
    ///
    /// # Errors
    ///
    /// [`Error`] where normalising, or a server behind that decodes more
    /// than RFC 3986 does, would change which resource the path names: an
    /// escaped `/`, `\` or zero byte in the path ([`Fault::EscapedSlash`],
    /// [`Fault::EscapedBackslash`], [`Fault::EscapedZero`]), a dot segment
    /// written with an escape ([`Fault::EscapedDotSegment`]), and, where
    /// `parameters` refuses them, a `;` ([`Fault::Parameter`]); each at its
    /// byte of the reference as written ([`fmt::Display`]).
    ///
    /// ```
    /// use atomos_uri::{Fault, Parameters, Reference};
    ///
    /// let read = Reference::read("HTTP://Example.COM/a/./b/../%7e%2fc?%41#%3a")?;
    /// assert_eq!(read.normalised(Parameters::Kept).map(|n| n.to_string()).map_err(|error| error.fault),
    ///     Err(Fault::EscapedSlash));
    /// let read = Reference::read("HTTP://Example.COM/a/./b/../%7e%3fc?%41#%3a")?;
    /// assert_eq!(read.normalised(Parameters::Kept)?.to_string(),
    ///     "http://example.com/a/~%3Fc?A#%3A");
    /// # Ok::<(), atomos_uri::Error>(())
    /// ```
    pub fn normalised(&self, parameters: Parameters) -> Result<Self, Error> {
        let at = self.scheme.as_ref().map_or(0, |scheme| scheme.len() + 1)
            + self
                .authority
                .as_ref()
                .map_or(0, |authority| authority.to_string().len() + 2);
        ambiguous(&self.path, at, parameters)?;
        let path = decoded_unreserved(&self.path);
        let path = if self.scheme.is_some() || path.starts_with('/') {
            without_dot_segments(&path)
        } else {
            path
        };
        let authority = self.authority.as_ref().map(|authority| Authority {
            userinfo: authority.userinfo.as_deref().map(decoded_unreserved),
            ..authority.clone()
        });
        Ok(Self {
            scheme: self.scheme.clone(),
            authority,
            path,
            query: self.query.as_deref().map(decoded_unreserved),
            fragment: self.fragment.as_deref().map(decoded_unreserved),
        }
        .guarded())
    }

    /// `path`, a relative reference's, merged with this base's (section
    /// 5.2.3): after the base's path to its last `/`, or after `/` where
    /// the base has an authority and an empty path.
    fn merged(&self, path: &str) -> String {
        match self.path.rsplit_once('/') {
            Some((directory, _)) => format!("{directory}/{path}"),
            None if self.authority.is_some() => format!("/{path}"),
            None => path.to_owned(),
        }
    }

    /// The same, with `/.` before a path that begins with `//` where it has
    /// no authority, so that the path does not read as one.
    fn guarded(mut self) -> Self {
        if self.authority.is_none() && self.path.starts_with("//") {
            self.path.insert_str(0, "/.");
        }
        self
    }
}

impl fmt::Display for Reference {
    /// Its components recomposed (section 5.3).
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(scheme) = &self.scheme {
            write!(formatter, "{scheme}:")?;
        }
        if let Some(authority) = &self.authority {
            write!(formatter, "//{authority}")?;
        }
        formatter.write_str(&self.path)?;
        if let Some(query) = &self.query {
            write!(formatter, "?{query}")?;
        }
        if let Some(fragment) = &self.fragment {
            write!(formatter, "#{fragment}")?;
        }
        Ok(())
    }
}

/// The first fault of `path`, which stands at `at`, that normalising it
/// would hide: an escaped `/`, `\` or zero byte, a dot segment written with
/// an escape, a `;` where `parameters` refuses it.
fn ambiguous(path: &str, at: usize, parameters: Parameters) -> Result<(), Error> {
    let bytes = path.as_bytes();
    for (offset, &byte) in bytes.iter().enumerate() {
        let fault = match (byte, bytes.get(offset + 1..offset + 3)) {
            (b'%', Some([b'2', b'f' | b'F'])) => Some(Fault::EscapedSlash),
            (b'%', Some([b'5', b'c' | b'C'])) => Some(Fault::EscapedBackslash),
            (b'%', Some([b'0', b'0'])) => Some(Fault::EscapedZero),
            (b';', _) if parameters == Parameters::Refused => Some(Fault::Parameter),
            _ => None,
        };
        if let Some(fault) = fault {
            return Err(Error::new(fault, at + offset));
        }
    }
    let mut start = 0;
    for segment in path.split('/') {
        if segment.contains('%') && matches!(decoded_unreserved(segment).as_str(), "." | "..") {
            return Err(Error::new(Fault::EscapedDotSegment, at + start));
        }
        start += segment.len() + 1;
    }
    Ok(())
}

/// `text`, a component read by the grammar, its escapes of unreserved
/// characters decoded and every other escape's digits in upper case
/// (section 6.2.2.2).
fn decoded_unreserved(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut written = String::with_capacity(text.len());
    let mut offset = 0;
    while let Some(&byte) = bytes.get(offset) {
        let escaped = (byte == b'%')
            .then(|| bytes.get(offset + 1..offset + 3))
            .flatten()
            .filter(|digits| digits.iter().all(u8::is_ascii_hexdigit))
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| {
                u8::from_str_radix(digits, 16)
                    .ok()
                    .map(|value| (digits, value))
            });
        match escaped {
            Some((_, value)) if grammar::unreserved(value) => {
                written.push(char::from(value));
                offset += 3;
            }
            Some((digits, _)) => {
                written.push('%');
                written.push_str(&digits.to_ascii_uppercase());
                offset += 3;
            }
            None => {
                let end = text[offset + 1..]
                    .find('%')
                    .map_or(text.len(), |next| offset + 1 + next);
                written.push_str(&text[offset..end]);
                offset = end;
            }
        }
    }
    written
}

/// `path` without its dot segments (section 5.2.4): each `.` gone, and each
/// `..` gone with the segment before it.
fn without_dot_segments(path: &str) -> String {
    let mut input = path;
    let mut output = String::with_capacity(path.len());
    let ending = |rest: &str| rest.is_empty() || rest.starts_with('/');
    while !input.is_empty() {
        if let Some(rest) = input
            .strip_prefix("../")
            .or_else(|| input.strip_prefix("./"))
        {
            input = rest;
        } else if let Some(rest) = input.strip_prefix("/.").filter(|rest| ending(rest)) {
            input = if rest.is_empty() { "/" } else { rest };
        } else if let Some(rest) = input.strip_prefix("/..").filter(|rest| ending(rest)) {
            input = if rest.is_empty() { "/" } else { rest };
            output.truncate(output.rfind('/').unwrap_or(0));
        } else if input == "." || input == ".." {
            input = "";
        } else {
            let end = input
                .bytes()
                .skip(1)
                .position(|byte| byte == b'/')
                .map_or(input.len(), |at| at + 1);
            let (segment, rest) = input.split_at(end);
            output.push_str(segment);
            input = rest;
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Parameters, Reference, without_dot_segments};
    use crate::authority::Host;
    use crate::error::{Component, Error, Fault};

    /// The base of RFC 3986 section 5.4's examples.
    const BASE: &str = "http://a/b/c/d;p?q";

    /// The pairs of `table`, a table printed as RFC 3986 section 5.4 prints
    /// its examples: each line a reference in quotes, `=`, and its target
    /// in quotes.
    fn printed(table: &str) -> Vec<(&str, &str)> {
        table
            .lines()
            .map(|line| {
                let quoted: Vec<&str> = line.split('"').collect();
                (quoted[1], quoted[3])
            })
            .collect()
    }

    /// `reference` resolved against [`BASE`], written.
    fn resolved(reference: &str) -> String {
        let base = Reference::read(BASE).expect("the base reads");
        let reference = Reference::read(reference).expect("the reference reads");
        base.resolve(&reference)
            .expect("a base with a scheme")
            .to_string()
    }

    /// RFC 3986 section 5.4.1's normal examples, as the RFC prints them:
    /// each reference, then the target it resolves to against [`BASE`].
    const NORMAL: &str = "\
    \"g:h\"        =  \"g:h\"
    \"g\"          =  \"http://a/b/c/g\"
    \"./g\"        =  \"http://a/b/c/g\"
    \"g/\"         =  \"http://a/b/c/g/\"
    \"/g\"         =  \"http://a/g\"
    \"//g\"        =  \"http://g\"
    \"?y\"         =  \"http://a/b/c/d;p?y\"
    \"g?y\"        =  \"http://a/b/c/g?y\"
    \"#s\"         =  \"http://a/b/c/d;p?q#s\"
    \"g#s\"        =  \"http://a/b/c/g#s\"
    \"g?y#s\"      =  \"http://a/b/c/g?y#s\"
    \";x\"         =  \"http://a/b/c/;x\"
    \"g;x\"        =  \"http://a/b/c/g;x\"
    \"g;x?y#s\"    =  \"http://a/b/c/g;x?y#s\"
    \"\"           =  \"http://a/b/c/d;p?q\"
    \".\"          =  \"http://a/b/c/\"
    \"./\"         =  \"http://a/b/c/\"
    \"..\"         =  \"http://a/b/\"
    \"../\"        =  \"http://a/b/\"
    \"../g\"       =  \"http://a/b/g\"
    \"../..\"      =  \"http://a/\"
    \"../../\"     =  \"http://a/\"
    \"../../g\"    =  \"http://a/g\"
";

    // Requirement: every normal example of RFC 3986 section 5.4.1 resolves
    // to the target the RFC gives. Technique: the specification's examples,
    // every row. Oracle: RFC 3986 section 5.4.1.
    #[test]
    fn the_normal_examples_resolve_as_the_rfc_resolves_them() {
        for (reference, target) in printed(NORMAL) {
            assert_eq!(resolved(reference), target, "{reference:?}");
        }
    }

    /// RFC 3986 section 5.4.2's abnormal examples, as the RFC prints them,
    /// a strict parser's target for `http:g`.
    const ABNORMAL: &str = "\
    \"../../../g\"       =  \"http://a/g\"
    \"../../../../g\"    =  \"http://a/g\"
    \"/./g\"             =  \"http://a/g\"
    \"/../g\"            =  \"http://a/g\"
    \"g.\"               =  \"http://a/b/c/g.\"
    \".g\"               =  \"http://a/b/c/.g\"
    \"g..\"              =  \"http://a/b/c/g..\"
    \"..g\"              =  \"http://a/b/c/..g\"
    \"./../g\"           =  \"http://a/b/g\"
    \"./g/.\"            =  \"http://a/b/c/g/\"
    \"g/./h\"            =  \"http://a/b/c/g/h\"
    \"g/../h\"           =  \"http://a/b/c/h\"
    \"g;x=1/./y\"        =  \"http://a/b/c/g;x=1/y\"
    \"g;x=1/../y\"       =  \"http://a/b/c/y\"
    \"g?y/./x\"          =  \"http://a/b/c/g?y/./x\"
    \"g?y/../x\"         =  \"http://a/b/c/g?y/../x\"
    \"g#s/./x\"          =  \"http://a/b/c/g#s/./x\"
    \"g#s/../x\"         =  \"http://a/b/c/g#s/../x\"
    \"http:g\"           =  \"http:g\"
";

    // Requirement: every abnormal example of RFC 3986 section 5.4.2
    // resolves to the target the RFC gives, a strict parser's for `http:g`.
    // Technique: the specification's examples, every row. Oracle: RFC 3986
    // section 5.4.2.
    #[test]
    fn the_abnormal_examples_resolve_as_the_rfc_resolves_them() {
        for (reference, target) in printed(ABNORMAL) {
            assert_eq!(resolved(reference), target, "{reference:?}");
        }
    }

    // Requirement: a reference's dot segments go where it carries its own
    // scheme or authority too, and a base with an authority and an empty
    // path, or with neither and a path of one segment, merges as section
    // 5.2.3 says. Technique: partition by what the base lacks. Oracle: RFC
    // 3986 sections 5.2.2 and 5.2.3 worked by hand.
    #[test]
    fn a_base_merges_by_what_it_has() {
        let base = |text| Reference::read(text).expect("the base reads");
        let reference = |text| Reference::read(text).expect("the reference reads");
        for (from, to, target) in [
            ("http://a", "g", "http://a/g"),
            ("http://a?q", "", "http://a?q"),
            ("urn:a", "b", "urn:b"),
            ("urn:a/b", "c?d", "urn:a/c?d"),
            ("http://a/b", "x:/c/../d", "x:/d"),
            ("http://a/b", "//h/c/./d?e#f", "http://h/c/d?e#f"),
            ("HTTP://a/b#f", "", "http://a/b"),
        ] {
            let resolved = base(from).resolve(&reference(to)).expect("a base");
            assert_eq!(resolved.to_string(), target, "{from:?} {to:?}");
        }
    }

    // Requirement: a target with no authority whose path begins with `//`
    // keeps `/.` before it, and so reads back as itself rather than as an
    // authority. Technique: error guessing, a dot segment before an empty
    // one. Oracle: the round trip.
    #[test]
    fn a_path_that_would_read_as_an_authority_is_kept_a_path() {
        let base = Reference::read("s:/a").expect("the base reads");
        for reference in ["/.//b", "s:/.//b"] {
            let target = base
                .resolve(&Reference::read(reference).expect("the reference reads"))
                .expect("a base");
            assert_eq!(target.to_string(), "s:/.//b");
            assert_eq!(target.authority(), None);
            assert_eq!(Reference::read(&target.to_string()), Ok(target));
        }
    }

    // Requirement: a base without a scheme resolves nothing. Technique:
    // partition, a relative base. Oracle: RFC 3986 section 5.1, a base is
    // a URI.
    #[test]
    fn a_relative_base_resolves_nothing() {
        let base = Reference::read("//a/b").expect("the base reads");
        let reference = Reference::read("c").expect("the reference reads");
        assert_eq!(base.resolve(&reference), None);
    }

    // Requirement: each component is read into its place, an authority's
    // parts too, and written back as it was.
    // Technique: partition of the forms of `hier-part` and `relative-part`,
    // each optional component present and absent. Oracle: RFC 3986
    // appendix A.
    #[test]
    fn each_component_is_read_into_its_place_and_written_back() {
        for (text, scheme, authority, path, query, fragment) in [
            ("", None, None, "", None, None),
            ("a/b", None, None, "a/b", None, None),
            ("/a:b", None, None, "/a:b", None, None),
            ("./a:b", None, None, "./a:b", None, None),
            ("mailto:x@y", Some("mailto"), None, "x@y", None, None),
            ("s:", Some("s"), None, "", None, None),
            ("s://", Some("s"), Some(""), "", None, None),
            (
                "s+v.1-2://u:p@h:80/x?y?/#z?/",
                Some("s+v.1-2"),
                Some("u:p@h:80"),
                "/x",
                Some("y?/"),
                Some("z?/"),
            ),
            ("//[::1]:8/", None, Some("[::1]:8"), "/", None, None),
            ("//h:8", None, Some("h:8"), "", None, None),
            ("file:///etc", Some("file"), Some(""), "/etc", None, None),
            ("?#", None, None, "", Some(""), Some("")),
            ("%41%7e", None, None, "%41%7e", None, None),
        ] {
            let read = Reference::read(text).expect(text);
            assert_eq!(read.scheme(), scheme, "{text:?}");
            assert_eq!(
                read.authority().map(ToString::to_string).as_deref(),
                authority,
                "{text:?}"
            );
            assert_eq!(read.path(), path, "{text:?}");
            assert_eq!(read.query(), query, "{text:?}");
            assert_eq!(read.fragment(), fragment, "{text:?}");
            assert_eq!(read.to_string(), text, "{text:?}");
        }
    }

    // Requirement: a reference says the bytes its components hold, so
    // that a holder can count what it keeps. Technique: partition of the
    // components, each present and absent. Oracle: specification -- each
    // component's text read into its place, by its length.
    #[test]
    fn a_reference_counts_the_bytes_of_its_components() {
        for (text, held) in [
            ("", 0),
            ("a/b", 3),
            ("s:", 1),
            ("s://u:p@h:80/x?y#z", 1 + 3 + 1 + 2 + 1 + 1),
            ("//[::1]:8/", 1),
            ("//name.example/", "name.example".len() + 1),
        ] {
            let read = Reference::read(text).expect(text);
            assert_eq!(read.held_bytes(), held, "{text:?}");
        }
    }

    // Requirement: a scheme, case-insensitive, is kept and written in
    // lower case, and nothing else changes case. Technique: partition by
    // the case of each part. Oracle: RFC 3986 section 3.1.
    #[test]
    fn a_scheme_is_kept_in_lower_case_alone() {
        let read = Reference::read("Urn:ISBN:1#A").expect("it reads");
        assert_eq!(read.scheme(), Some("urn"));
        assert_eq!(read.to_string(), "urn:ISBN:1#A");
    }

    // Requirement: an authority's user information is handed back as
    // written, its host and port read. Technique: partition, each present
    // and absent. Oracle: RFC 3986 section 3.2.
    #[test]
    fn an_authority_hands_back_its_parts() {
        let read = Reference::read("//u%40:p@[::1]:443").expect("it reads");
        let authority = read.authority().expect("an authority");
        assert_eq!(authority.userinfo(), Some("u%40:p"));
        assert_eq!(
            authority.host(),
            Some(&Host::V6(std::net::Ipv6Addr::LOCALHOST))
        );
        assert_eq!(authority.port(), Some(443));
        let read = Reference::read("//H.").expect("it reads");
        let authority = read.authority().expect("an authority");
        assert_eq!(
            (
                authority.userinfo(),
                authority.host().map(ToString::to_string),
                authority.port()
            ),
            (None, Some("h".to_owned()), None)
        );
        assert_eq!(read.to_string(), "//h");
    }

    // Requirement: a text outside the grammar is refused with its fault
    // and at the byte it stands at -- an escape's failure at its `%`.
    // Technique: error guessing, one wrong byte in each component and in
    // each part of an authority. Oracle: RFC 3986 appendix A.
    #[test]
    fn a_wrong_byte_is_refused_where_it_stands() {
        let byte = |component, byte| Fault::Byte { component, byte };
        for (text, fault, offset) in [
            (":a", Fault::SchemeStart, 0),
            ("1a:b", Fault::SchemeStart, 0),
            ("a_b:c", Fault::SchemeByte(b'_'), 1),
            ("s:a b", byte(Component::Path, b' '), 3),
            ("s:a%4", Fault::Escape(Component::Path), 3),
            ("s:a%4g", Fault::Escape(Component::Path), 3),
            ("a?b c", byte(Component::Query, b' '), 3),
            ("a#b#c", byte(Component::Fragment, b'#'), 3),
            ("a#%zz", Fault::Escape(Component::Fragment), 2),
            ("//a b", Fault::LabelByte(b' '), 3),
            ("//u@h@i", Fault::Credential, 3),
            ("//u^@h", Fault::Credential, 3),
            ("//h:8a", Fault::Port("8a".to_owned()), 4),
            ("//h:8:9", Fault::Port("8:9".to_owned()), 4),
            ("//[::1", Fault::Unclosed, 6),
            ("//[::1]x", Fault::AfterLiteral(b'x'), 7),
            ("//[::g]", Fault::Literal("[::g]".to_owned()), 3),
            ("//[1.2.3.4]", Fault::Literal("[1.2.3.4]".to_owned()), 3),
            ("//[v1.a]", Fault::Literal("[v1.a]".to_owned()), 3),
            ("//::1:80/", Fault::Unbracketed("::1:80".to_owned()), 2),
            ("//127.1/", Fault::Numeric("127.1".to_owned()), 2),
            ("//a%41/", Fault::LabelByte(b'%'), 3),
            ("s:\u{e9}", byte(Component::Path, 0xc3), 2),
        ] {
            assert_eq!(
                Reference::read(text),
                Err(Error { fault, offset }),
                "{text:?}"
            );
        }
    }

    // Requirement: a refusal names the component, what it expected there
    // and the byte. Technique: the cases clarity round 33 found said by a
    // byte alone. Oracle: the sentences.
    #[test]
    fn a_refusal_says_what_was_expected_and_where() {
        let said = |text: &str| Reference::read(text).map_err(|error| atomos_error::said(&error));
        assert_eq!(
            said("http://[::1/"),
            Err("the IPv6 literal has no closing `]`, at byte 11".to_owned())
        );
        assert_eq!(
            said("http://host:port/"),
            Err("the port \"port\" is no number from 0 to 65535, at byte 12".to_owned())
        );
        assert_eq!(
            said("s:a b"),
            Err("the path holds the byte 0x20, a byte it does not take, at byte 3".to_owned())
        );
        assert_eq!(
            said("s:a?%"),
            Err(
                "the query holds a `%` not followed by two hexadecimal digits, at byte 4"
                    .to_owned()
            )
        );
        assert_eq!(
            said("a_b:c"),
            Err("the scheme holds `_`, where only letters, digits, `+`, `-` and `.` stand, at byte 1".to_owned())
        );
        assert_eq!(
            said(":a"),
            Err("the scheme does not begin with a letter, at byte 0".to_owned())
        );
        for (component, word) in [
            (Component::Scheme, "scheme"),
            (Component::Userinfo, "user information"),
            (Component::Host, "host"),
            (Component::Port, "port"),
            (Component::Path, "path"),
            (Component::Query, "query"),
            (Component::Fragment, "fragment"),
        ] {
            assert_eq!(component.to_string(), word);
        }
    }

    /// Verifies: REQ-FORMAT-282. Requirement: a reference is shown without
    /// its user information, its
    /// query and its fragment, and one without them unchanged. Technique:
    /// partition, each part present and absent. Oracle: the ruling of
    /// 2026-12-28 00:32 (a refused URL names no token or password).
    #[test]
    fn a_reference_is_shown_without_what_may_be_a_secret() {
        for (text, shown) in [
            ("https://user:pass@h:8443/a?token=t#f", "https://h:8443/a"),
            ("https://h/a", "https://h/a"),
            ("s:a", "s:a"),
            ("//u@h", "//h"),
            ("?q", ""),
        ] {
            let read = Reference::read(text).expect(text);
            assert_eq!(read.said(), shown, "{text:?}");
        }
    }

    // Requirement: pairs added to a reference follow its own query as it
    // was written, and its fragment is dropped. Technique: partition, no
    // query, an empty one, one of its own, and no pairs. Oracle: RFC 3986
    // section 3.4, a query is its writer's.
    #[test]
    fn pairs_follow_a_reference_s_own_query() {
        let mut pairs = crate::Query::default();
        pairs.push("scope", "a b");
        for (text, added, written) in [
            ("http://h/t#f", &pairs, "http://h/t?scope=a%20b"),
            ("http://h/t?", &pairs, "http://h/t?scope=a%20b"),
            (
                "http://h/t?x=%7e&y+z#f",
                &pairs,
                "http://h/t?x=%7e&y+z&scope=a%20b",
            ),
            ("http://h/t?x#f", &crate::Query::default(), "http://h/t?x"),
        ] {
            let read = Reference::read(text).expect(text);
            assert_eq!(read.with_pairs(added).to_string(), written, "{text:?}");
        }
    }

    // Requirement: a reference's origin form is its path, `/` for an empty
    // one, and its query. Technique: partition, a path and a query each
    // present and absent. Oracle: RFC 9112 section 3.2.1.
    #[test]
    fn the_origin_form_is_the_path_and_query() {
        for (text, origin) in [
            ("http://h", "/"),
            ("http://h?q", "/?q"),
            ("http://h/a/b?c=d#e", "/a/b?c=d"),
            ("http://h/a", "/a"),
        ] {
            let read = Reference::read(text).expect(text);
            assert_eq!(read.origin_form(), origin, "{text:?}");
        }
    }

    /// Verifies: REQ-FORMAT-280. Requirement: normalising decodes the
    /// escapes of unreserved
    /// characters, writes every other escape's digits in upper case and
    /// removes the dot segments of a path that is not relative.
    /// Technique: partition, each step of section 6.2.2 alone and a
    /// relative path. Oracle: RFC 3986 section 6.2.2's own examples
    /// (`example://a/b/c/%7Bfoo%7D`) and its rules worked by hand.
    #[test]
    fn a_reference_is_normalised_as_section_6_2_2_says() {
        for (text, normal) in [
            (
                "eXAMPLE://a/./b/../b/%63/%7bfoo%7d",
                "example://a/b/c/%7Bfoo%7D",
            ),
            (
                "http://u%7e%3a@h/%7E?%61%2f#%41%e9",
                "http://u~%3A@h/~?a%2F#A%E9",
            ),
            ("http://h/a/b/../../../c", "http://h/c"),
            ("../a/./b%2e/", "../a/./b./"),
            ("/a/./b", "/a/b"),
            ("s:a/../b", "s:/b"),
            ("s:/.//a/./b", "s:/.//a/b"),
            ("http://h/a;p/b", "http://h/a;p/b"),
            ("http://h/%25", "http://h/%25"),
        ] {
            let read = Reference::read(text).expect(text);
            let normalised = read.normalised(Parameters::Kept).expect(text);
            assert_eq!(normalised.to_string(), normal, "{text:?}");
            assert_eq!(
                normalised.normalised(Parameters::Kept).as_ref(),
                Ok(&normalised),
                "{text:?}"
            );
        }
    }

    /// Verifies: REQ-FORMAT-280. Requirement: a path whose meaning
    /// normalising, or a server behind
    /// that decodes more, would change is refused at its byte: an escaped
    /// `/`, `\` or zero byte, a dot segment written with an escape, and a
    /// `;` where the caller refuses parameters. Technique: error guessing,
    /// each breaker in either case, and the same bytes outside the path.
    /// Oracle: the refusals of the canonical request (06-edge item 11).
    #[test]
    fn a_path_normalising_would_change_is_refused_at_its_byte() {
        for (text, parameters, fault, offset) in [
            ("http://h/a%2fb", Parameters::Kept, Fault::EscapedSlash, 10),
            ("http://h/a%2Fb", Parameters::Kept, Fault::EscapedSlash, 10),
            (
                "http://h/a%5cb",
                Parameters::Kept,
                Fault::EscapedBackslash,
                10,
            ),
            ("http://h/a%00b", Parameters::Kept, Fault::EscapedZero, 10),
            (
                "http://h/%2e%2E/x",
                Parameters::Kept,
                Fault::EscapedDotSegment,
                9,
            ),
            (
                "http://h/a/.%2e",
                Parameters::Kept,
                Fault::EscapedDotSegment,
                11,
            ),
            (
                "http://h/a/%2E",
                Parameters::Kept,
                Fault::EscapedDotSegment,
                11,
            ),
            ("http://u@h/a;b", Parameters::Refused, Fault::Parameter, 12),
            ("/a;b", Parameters::Refused, Fault::Parameter, 2),
        ] {
            let read = Reference::read(text).expect(text);
            assert_eq!(
                read.normalised(parameters),
                Err(Error { fault, offset }),
                "{text:?}"
            );
        }
        for kept in ["http://h/a?b%2Fc;d#%00", "http://h/a%2e"] {
            let read = Reference::read(kept).expect(kept);
            assert!(read.normalised(Parameters::Refused).is_ok(), "{kept:?}");
        }
    }

    // Requirement: dot segments are removed as section 5.2.4's own walk
    // through `/a/b/c/./../../g` and `mid/content=5/../6` removes them.
    // Technique: the specification's examples. Oracle: RFC 3986 section
    // 5.2.4.
    #[test]
    fn dot_segments_go_as_the_rfc_walks_them() {
        assert_eq!(without_dot_segments("/a/b/c/./../../g"), "/a/g");
        assert_eq!(without_dot_segments("mid/content=5/../6"), "mid/6");
        assert_eq!(without_dot_segments("../a/./b/.."), "a/");
        // Step 2D: a path that is a dot segment alone is removed whole.
        assert_eq!(without_dot_segments("."), "");
        assert_eq!(without_dot_segments(".."), "");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Requirement: a path without its dot segments has none to lose.
        // Technique: property, any path of segments, dots among them.
        // Oracle: relation, idempotence.
        #[test]
        fn dot_segments_removed_twice_are_removed_once(
            path in "(/|\\.|\\.\\.|a|%41)*",
        ) {
            let once = without_dot_segments(&path);
            prop_assert_eq!(without_dot_segments(&once), once);
        }
    }
}
