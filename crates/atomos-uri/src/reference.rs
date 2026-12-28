// SPDX-License-Identifier: Apache-2.0

//! A URI reference (RFC 3986 section 4.1): read by the grammar of the RFC's
//! appendix A, written back by its section 5.3, and resolved against a base
//! by its section 5.2.
//!
//! A reference is a URI -- `scheme ":" hier-part [ "?" query ] [ "#"
//! fragment ]` -- or a relative reference, the same without its scheme,
//! whose first segment then holds no `:` lest it read as one. Its
//! components are kept as they were written, escapes and case included, but
//! for its scheme, which is case-insensitive and kept in lower case
//! (section 3.1): what normalising the rest would do (section 6.2.2) changes
//! what some readers take a reference to mean, and is the caller's to ask
//! for.

use std::fmt;
use std::net::Ipv6Addr;

/// A URI reference, read strictly: each component within its grammar.
///
/// ```
/// use atomos_uri::Reference;
///
/// let read = Reference::read("https://user@example.com:8443/a/b?c=d#e")?;
/// assert_eq!(read.scheme(), Some("https"));
/// assert_eq!(read.authority().map(|authority| authority.host()), Some("example.com"));
/// assert_eq!(read.path(), "/a/b");
/// assert_eq!(read.query(), Some("c=d"));
/// assert_eq!(read.fragment(), Some("e"));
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

/// A reference's authority (section 3.2): the user information, the host
/// -- an IP literal in its brackets, or a registered name or IPv4 address
/// -- and the port, each as it was written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Authority {
    userinfo: Option<String>,
    host: String,
    port: Option<String>,
}

/// A text that is no URI reference: the component it fails in, and the
/// byte -- counted from the text's first -- where it fails; for a `%` not
/// followed by two hexadecimal digits, the `%`'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the URI reference's {component} is malformed at byte {offset}")]
pub struct Error {
    /// The component the byte stands in.
    pub component: Component,
    /// Where the byte stands.
    pub offset: usize,
}

/// A component of a URI reference (section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Component {
    /// Its scheme (section 3.1).
    Scheme,
    /// Its authority (section 3.2).
    Authority,
    /// Its path (section 3.3).
    Path,
    /// Its query (section 3.4).
    Query,
    /// Its fragment (section 3.5).
    Fragment,
}

impl fmt::Display for Component {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Scheme => "scheme",
            Self::Authority => "authority",
            Self::Path => "path",
            Self::Query => "query",
            Self::Fragment => "fragment",
        })
    }
}

impl Reference {
    /// `text` read as a URI reference.
    ///
    /// # Errors
    ///
    /// [`Error`], naming the first byte outside its component's grammar.
    pub fn read(text: &str) -> Result<Self, Error> {
        let (rest, fragment) = match text.split_once('#') {
            Some((rest, fragment)) => (
                rest,
                Some(checked(
                    fragment,
                    rest.len() + 1,
                    Component::Fragment,
                    query_byte,
                )?),
            ),
            None => (text, None),
        };
        let (rest, query) = match rest.split_once('?') {
            Some((rest, query)) => (
                rest,
                Some(checked(
                    query,
                    rest.len() + 1,
                    Component::Query,
                    query_byte,
                )?),
            ),
            None => (rest, None),
        };
        // A `:` before any `/` ends a scheme; a relative reference's first
        // segment holds none (section 4.2).
        let (scheme, hierarchy, at) = match rest.split_once(':') {
            Some((scheme, hierarchy)) if !scheme.contains('/') => {
                (Some(scheme_read(scheme)?), hierarchy, scheme.len() + 1)
            }
            _ => (None, rest, 0),
        };
        let (authority, path, at) = match hierarchy.strip_prefix("//") {
            Some(after) => {
                let (authority, path) = after.split_at(after.find('/').unwrap_or(after.len()));
                (
                    Some(Authority::read(authority, at + 2)?),
                    path,
                    at + 2 + authority.len(),
                )
            }
            None => (None, hierarchy, at),
        };
        Ok(Self {
            scheme,
            authority,
            path: checked(path, at, Component::Path, path_byte)?,
            query,
            fragment,
        })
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

impl Authority {
    /// `text`, which stands at `at`, read as an authority.
    fn read(text: &str, at: usize) -> Result<Self, Error> {
        let refused = |offset| Error {
            component: Component::Authority,
            offset,
        };
        let (userinfo, rest, at) = match text.split_once('@') {
            Some((userinfo, rest)) => (
                Some(checked(userinfo, at, Component::Authority, userinfo_byte)?),
                rest,
                at + userinfo.len() + 1,
            ),
            None => (None, text, at),
        };
        let (host, port) = if rest.starts_with('[') {
            let end = rest.find(']').ok_or(refused(at + rest.len()))?;
            let (literal, after) = rest.split_at(end + 1);
            literal_read(literal, at)?;
            let port = match after.strip_prefix(':') {
                Some(port) => Some(port),
                None if after.is_empty() => None,
                None => return Err(refused(at + end + 1)),
            };
            (literal.to_owned(), port)
        } else {
            let (host, port) = rest
                .split_once(':')
                .map_or((rest, None), |(host, port)| (host, Some(port)));
            (
                checked(host, at, Component::Authority, registered_byte)?,
                port,
            )
        };
        let port_at = at + host.len() + 1;
        if let Some(wrong) =
            port.and_then(|port| port.bytes().position(|byte| !byte.is_ascii_digit()))
        {
            return Err(refused(port_at + wrong));
        }
        Ok(Self {
            userinfo,
            host,
            port: port.map(str::to_owned),
        })
    }

    /// Its user information, without its `@`, where it has any.
    #[must_use]
    pub fn userinfo(&self) -> Option<&str> {
        self.userinfo.as_deref()
    }

    /// Its host: an IP literal in its brackets, or a registered name or an
    /// IPv4 address, perhaps empty.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Its port's digits, without its `:`, where it has a port -- perhaps
    /// none, which section 3.2.3 allows.
    #[must_use]
    pub fn port(&self) -> Option<&str> {
        self.port.as_deref()
    }
}

impl fmt::Display for Authority {
    /// `[ userinfo "@" ] host [ ":" port ]`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(userinfo) = &self.userinfo {
            write!(formatter, "{userinfo}@")?;
        }
        formatter.write_str(&self.host)?;
        if let Some(port) = &self.port {
            write!(formatter, ":{port}")?;
        }
        Ok(())
    }
}

/// `text` read as a scheme (section 3.1): a letter, then letters, digits,
/// `+`, `-` and `.`; kept in lower case.
fn scheme_read(text: &str) -> Result<String, Error> {
    let wrong = text.bytes().enumerate().position(|(at, byte)| {
        !(byte.is_ascii_alphabetic()
            || (at > 0 && (byte.is_ascii_digit() || matches!(byte, b'+' | b'-' | b'.'))))
    });
    match wrong.or(text.is_empty().then_some(0)) {
        Some(offset) => Err(Error {
            component: Component::Scheme,
            offset,
        }),
        None => Ok(text.to_ascii_lowercase()),
    }
}

/// `literal`, which stands at `at`, read as an IP literal (section 3.2.2):
/// an IPv6 address, or an address of a version to come, in brackets.
fn literal_read(literal: &str, at: usize) -> Result<(), Error> {
    let inner = literal
        .strip_prefix('[')
        .and_then(|literal| literal.strip_suffix(']'))
        .unwrap_or_default();
    let read = match inner.strip_prefix(['v', 'V']) {
        Some(future) => future_read(future, at + 2),
        None => inner.parse::<Ipv6Addr>().map(|_| ()).map_err(|_| at + 1),
    };
    read.map_err(|offset| Error {
        component: Component::Authority,
        offset,
    })
}

/// `text`, which stands at `at`, read as what follows an `IPvFuture`'s `v`:
/// its version in hexadecimal digits, a `.`, and the address.
fn future_read(text: &str, at: usize) -> Result<(), usize> {
    let (version, address) = text.split_once('.').ok_or(at + text.len())?;
    let address_at = at + version.len() + 1;
    let wrong_version = version.bytes().position(|byte| !byte.is_ascii_hexdigit());
    let wrong_address = address
        .bytes()
        .position(|byte| !(unreserved(byte) || sub_delimiter(byte) || byte == b':'));
    match (
        wrong_version,
        version.is_empty(),
        wrong_address,
        address.is_empty(),
    ) {
        (Some(wrong), ..) => Err(at + wrong),
        (None, true, ..) => Err(at),
        (None, false, Some(wrong), _) => Err(address_at + wrong),
        (None, false, None, true) => Err(address_at),
        (None, false, None, false) => Ok(()),
    }
}

/// `text`, which stands at `at`, kept where each of its bytes is one
/// `allowed` takes or belongs to an escape -- a `%` and two hexadecimal
/// digits.
fn checked(
    text: &str,
    at: usize,
    component: Component,
    allowed: fn(u8) -> bool,
) -> Result<String, Error> {
    // The digits an escape still owes, and where its `%` stands.
    let mut owed = 0;
    let mut escape = 0;
    for (offset, byte) in text.bytes().enumerate() {
        let wrong = match (owed, byte) {
            (0, b'%') => {
                (owed, escape) = (2, offset);
                None
            }
            (0, byte) => (!allowed(byte)).then_some(offset),
            (_, byte) => {
                owed -= 1;
                (!byte.is_ascii_hexdigit()).then_some(escape)
            }
        };
        if let Some(offset) = wrong {
            return Err(Error {
                component,
                offset: at + offset,
            });
        }
    }
    match owed {
        0 => Ok(text.to_owned()),
        _ => Err(Error {
            component,
            offset: at + escape,
        }),
    }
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

/// `unreserved` (section 2.3).
fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// `sub-delims` (section 2.2).
fn sub_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

/// A byte of `userinfo` but an escape's (section 3.2.1).
fn userinfo_byte(byte: u8) -> bool {
    unreserved(byte) || sub_delimiter(byte) || byte == b':'
}

/// A byte of `reg-name` but an escape's (section 3.2.2), which an IPv4
/// address's are too.
fn registered_byte(byte: u8) -> bool {
    unreserved(byte) || sub_delimiter(byte)
}

/// A byte of a path but an escape's: `pchar` or `/` (section 3.3).
fn path_byte(byte: u8) -> bool {
    unreserved(byte) || sub_delimiter(byte) || matches!(byte, b':' | b'@' | b'/')
}

/// A byte of a query or a fragment but an escape's: `pchar`, `/` or `?`
/// (sections 3.4 and 3.5).
fn query_byte(byte: u8) -> bool {
    path_byte(byte) || byte == b'?'
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Component, Error, Reference, without_dot_segments};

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
            ("//[v1F.a:b]", None, Some("[v1F.a:b]"), "", None, None),
            ("//h:", None, Some("h:"), "", None, None),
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

    // Requirement: a scheme, case-insensitive, is kept and written in
    // lower case, and nothing else changes case. Technique: partition by
    // the case of each part. Oracle: RFC 3986 section 3.1.
    #[test]
    fn a_scheme_is_kept_in_lower_case_alone() {
        let read = Reference::read("Urn:ISBN:1#A").expect("it reads");
        assert_eq!(read.scheme(), Some("urn"));
        assert_eq!(read.to_string(), "urn:ISBN:1#A");
    }

    // Requirement: an authority's user information, host and port are each
    // handed back as written. Technique: partition, each present and
    // absent. Oracle: RFC 3986 section 3.2.
    #[test]
    fn an_authority_hands_back_its_parts() {
        let read = Reference::read("//u%40:p@[::1]:443").expect("it reads");
        let authority = read.authority().expect("an authority");
        assert_eq!(authority.userinfo(), Some("u%40:p"));
        assert_eq!(authority.host(), "[::1]");
        assert_eq!(authority.port(), Some("443"));
        let read = Reference::read("//h").expect("it reads");
        let authority = read.authority().expect("an authority");
        assert_eq!(
            (authority.userinfo(), authority.host(), authority.port()),
            (None, "h", None)
        );
    }

    // Requirement: a text outside the grammar is refused in the component
    // and at the byte it fails at -- an escape's failure at its `%`.
    // Technique: error guessing, one wrong byte in each component and in
    // each part of an authority. Oracle: RFC 3986 appendix A.
    #[test]
    fn a_wrong_byte_is_refused_where_it_stands() {
        for (text, component, offset) in [
            (":a", Component::Scheme, 0),
            ("1a:b", Component::Scheme, 0),
            ("a_b:c", Component::Scheme, 1),
            ("s:a b", Component::Path, 3),
            ("s:a%4", Component::Path, 3),
            ("s:a%4g", Component::Path, 3),
            ("a?b c", Component::Query, 3),
            ("a#b#c", Component::Fragment, 3),
            ("a#%zz", Component::Fragment, 2),
            ("//a b", Component::Authority, 3),
            ("//u@h@i", Component::Authority, 5),
            ("//u^@h", Component::Authority, 3),
            ("//h:8a", Component::Authority, 5),
            ("//h:8:9", Component::Authority, 5),
            ("//[::1", Component::Authority, 6),
            ("//[::1]x", Component::Authority, 7),
            ("//[::g]", Component::Authority, 3),
            ("//[1.2.3.4]", Component::Authority, 3),
            ("//[v.a]", Component::Authority, 4),
            ("//[vg.a]", Component::Authority, 4),
            ("//[v1]", Component::Authority, 5),
            ("//[v1.]", Component::Authority, 6),
            ("//[v1.^]", Component::Authority, 6),
            ("s:\u{e9}", Component::Path, 2),
        ] {
            assert_eq!(
                Reference::read(text),
                Err(Error { component, offset }),
                "{text:?}"
            );
        }
    }

    // Requirement: a refusal says its component and its byte. Technique:
    // one refusal of each component. Oracle: the sentence.
    #[test]
    fn a_refusal_says_where_it_fails() {
        for (component, word) in [
            (Component::Scheme, "scheme"),
            (Component::Authority, "authority"),
            (Component::Path, "path"),
            (Component::Query, "query"),
            (Component::Fragment, "fragment"),
        ] {
            assert_eq!(
                Error {
                    component,
                    offset: 7
                }
                .to_string(),
                format!("the URI reference's {word} is malformed at byte 7")
            );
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
