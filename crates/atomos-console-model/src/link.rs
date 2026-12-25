// SPDX-License-Identifier: GPL-3.0-or-later

//! The links a terminal shows, and what opening one opens.
//!
//! A terminal has links of two kinds. A program marks one explicitly with
//! the escape sequence OSC 8 (`ESC ] 8 ; ; <uri> ST <text> ESC ] 8 ; ; ST`),
//! which VTE frames and hands on as the hyperlink under the pointer; and
//! text that looks like an address is found by the five patterns upstream
//! gives VTE ([`PATTERNS`], `kgx-terminal.c`, adapted there from Pantheon
//! Terminal). Upstream parses either with `g_uri_parse_relative` against
//! the shell's directory and opens what results. Here [`Link::read`]
//! reads it first:
//!
//! - the text is at most [`MAX_LENGTH`] bytes, with no white space and no
//!   control character;
//! - text a pattern found becomes the address it stands for: a `www.` or
//!   `ftp.` name is an `http://` address, and a mail
//!   address without `mailto:` gets it, as GNOME Terminal's flavours do.
//!   Upstream resolved them against the directory, so that
//!   `www.gnome.org` opened as a file of that name in it (F1 of the port);
//! - a hyperlink with no scheme is a path relative to the shell's
//!   directory, resolved as RFC 3986 section 5.2 resolves a reference
//!   (dot segments removed, never above the root);
//! - a `file` link is a [`Link::File`], opened on this machine only: one
//!   on another host is refused, saying both hosts, as upstream refuses it
//!   (`kgx_uri_is_non_local_file`);
//! - every other link is a [`Link::Address`], its scheme in lower case,
//!   opened by the desktop's portal, which chooses the app. A hyperlink's
//!   scheme is one a pattern finds ([`SCHEMES`]): upstream opened any, so
//!   that a program could have a click hand the portal an address of any
//!   handler an app registered; the patterns are what upstream itself
//!   deemed a link.

use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;

use crate::location::Location;

/// The longest link read, in bytes: twice the 2083 bytes VTE keeps of an
/// OSC 8 address, which no address in practical use exceeds.
pub const MAX_LENGTH: usize = 4096;

/// The schemes a hyperlink may have, in lower case and with their colon:
/// those [`PATTERNS`] find, and no other -- a program's mark opens what the
/// same text written out would.
pub const SCHEMES: [&str; 32] = [
    "news:", "telnet:", "nntp:", "file:", "http:", "https:", "ftp:", "ftps:", "sftp:", "webcal:",
    "irc:", "ldap:", "ldaps:", "nfs:", "smb:", "rsync:", "ssh:", "rlogin:", "git:", "git+ssh:",
    "bzr:", "bzr+ssh:", "svn:", "svn+ssh:", "hg:", "mailto:", "magnet:", "callto:", "h323:",
    "sip:", "man:", "info:",
];

/// What a pattern found stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Flavour {
    /// An address with its scheme, read as it is.
    AsIs,
    /// A host name starting `www.` or `ftp.`: an `http://` address, as
    /// GNOME Terminal reads it.
    DefaultToWeb,
    /// A call address, `callto:`, `h323:` or `sip:`, read as it is.
    Call,
    /// A mail address, with or without `mailto:`.
    Mail,
    /// A `news:`, `man:` or `info:` name, read as it is.
    Name,
}

/// The patterns upstream gives VTE to find addresses in a terminal's text,
/// each with what it finds; VTE compiles them with PCRE2 (`PCRE2_MULTILINE`)
/// and the program adds them in this order.
///
/// Ported from `kgx-terminal.c`'s `links`, with one change (F2 of the
/// port): upstream's scheme list holds two line breaks, after `webcal:` and
/// `git:`, which the macro's strings carried into the pattern, so that
/// neither scheme matched unless a line break followed it.
pub const PATTERNS: [(&str, Flavour); 5] = [
    (
        concat!(
            "(?:news:|telnet:|nntp:|file:\\/|https?:|ftps?:|sftp:|webcal:",
            "|irc:|sftp:|ldaps?:|nfs:|smb:|rsync:|ssh:|rlogin:|telnet:|git:",
            "|git\\+ssh:|bzr:|bzr\\+ssh:|svn:|svn\\+ssh:|hg:|mailto:|magnet:)",
            "//(?:[-[:alnum:]]+(?:[-[:alnum:]\\Q,?;.:/!%$^*&~\"#'\\E]+)?\\@)?",
            "[-[:alnum:]]+(\\.[-[:alnum:]]+)*(?:\\:[[:digit:]]{1,5})?",
            "(?:(/[-[:alnum:]\\Q_$.+!*,;:@&=?/~#%\\E]+(?:[(][-[:alnum:]\\Q_$.+!*,;:@&=?/~#%\\E]*[)])*",
            "[-[:alnum:]\\Q_$.+!*,;:@&=?/~#%\\E]*)*[^\\Q]'.}>) \t\r\n,\"\\E])?"
        ),
        Flavour::AsIs,
    ),
    (
        concat!(
            "(?:www|ftp)[-[:alnum:]]*\\.[-[:alnum:]]+(\\.[-[:alnum:]]+)*",
            "(?:\\:[[:digit:]]{1,5})?",
            "(?:(/[-[:alnum:]\\Q_$.+!*,;:@&=?/~#%\\E]+(?:[(][-[:alnum:]\\Q_$.+!*,;:@&=?/~#%\\E]*[)])*",
            "[-[:alnum:]\\Q_$.+!*,;:@&=?/~#%\\E]*)*[^\\Q]'.}>) \t\r\n,\"\\E])?"
        ),
        Flavour::DefaultToWeb,
    ),
    (
        concat!(
            "(?:callto:|h323:|sip:)[-[:alnum:]][-[:alnum:].]*",
            "(?:(?:\\:[[:digit:]]{1,5})?/[a-z0-9]+)?\\@",
            "[-[:alnum:]]+(\\.[-[:alnum:]]+)*"
        ),
        Flavour::Call,
    ),
    (
        concat!(
            "(?:mailto:)?[-[:alnum:]][-[:alnum:].]*\\@",
            "[-[:alnum:]]+\\.[-[:alnum:]]+(\\.[-[:alnum:]]+)*"
        ),
        Flavour::Mail,
    ),
    (
        "(?:news:|man:|info:)[-[:alnum:]\\Q^_{|}~!\"#$%&'()*+,./;:=?`\\E]+",
        Flavour::Name,
    ),
];

/// What a link opens.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Link {
    /// A file or folder on this machine.
    File(PathBuf),
    /// An address the portal opens, its scheme in lower case.
    Address(String),
}

/// Why a link is not opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// It is longer than [`MAX_LENGTH`], holds white space or a control
    /// character, or is no address.
    #[error("the link is malformed")]
    Malformed,
    /// It names a file on another machine.
    #[error("the link names a file on {0}")]
    OtherHost(String),
    /// A program marked it with a scheme no pattern finds.
    #[error("the link's scheme {0:?} is not one the Console opens")]
    Scheme(String),
}

impl Link {
    /// What `text` opens, found by a pattern of `flavour` -- or, where
    /// `flavour` is none, marked by the program as a hyperlink -- in a
    /// terminal whose shell is in `directory`, on the machine `hostname`.
    ///
    /// # Errors
    ///
    /// [`Refusal`] where the link is malformed, names a file on another
    /// machine, or is a hyperlink of a scheme no pattern finds.
    pub fn read(
        text: &str,
        flavour: Option<Flavour>,
        directory: Option<&Location>,
        hostname: &str,
    ) -> Result<Self, Refusal> {
        if text.is_empty()
            || text.len() > MAX_LENGTH
            || text
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
        {
            return Err(Refusal::Malformed);
        }
        let address = match flavour {
            Some(Flavour::DefaultToWeb) => format!("http://{text}"),
            Some(Flavour::Mail) if scheme(text).is_none() => format!("mailto:{text}"),
            _ => text.to_owned(),
        };
        let Some(scheme) = scheme(&address) else {
            // Only a hyperlink is relative: a pattern's text has a scheme
            // or was given one.
            let directory = directory
                .filter(|_| flavour.is_none())
                .ok_or(Refusal::Malformed)?;
            return relative(&address, directory, hostname);
        };
        let scheme_lower = scheme.to_ascii_lowercase();
        if flavour.is_none() && !SCHEMES.contains(&scheme_lower.as_str()) {
            return Err(Refusal::Scheme(scheme_lower));
        }
        if scheme.eq_ignore_ascii_case("file:") {
            let location =
                Location::read(&resolved_file(&address)).map_err(|_| Refusal::Malformed)?;
            return if location.is_local(hostname) {
                Ok(Self::File(location.path().to_path_buf()))
            } else {
                Err(Refusal::OtherHost(location.host().to_owned()))
            };
        }
        let rest = address.get(scheme.len()..).unwrap_or_default();
        Ok(Self::Address(format!("{scheme_lower}{rest}")))
    }

    /// The link as an address: a file's as a `file://` URI, its bytes
    /// escaped where RFC 3986 section 3.3 does not allow them in a path.
    #[must_use]
    pub fn address(&self) -> String {
        match self {
            Self::File(path) => format!("file://{}", escaped(path.as_os_str().as_bytes())),
            Self::Address(address) => address.clone(),
        }
    }
}

/// `bytes` as a URI's path: every byte RFC 3986 section 3.3 does not allow
/// in one escaped as `%XX`.
fn escaped(bytes: &[u8]) -> String {
    let mut path = String::with_capacity(bytes.len());
    for byte in bytes {
        if byte.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:@".contains(byte) {
            path.push(char::from(*byte));
        } else {
            // In the upper case RFC 3986 section 2.1 asks.
            path.push('%');
            path.push_str(&atomos_hexadecimal::encode_upper([*byte]));
        }
    }
    path
}

/// The scheme `text` starts with, with its colon: RFC 3986 section 3.1's
/// `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"`.
fn scheme(text: &str) -> Option<&str> {
    let (scheme, _) = text.split_once(':')?;
    let mut characters = scheme.chars();
    let first = characters.next()?;
    (first.is_ascii_alphabetic()
        && characters.all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '.')
        }))
    .then(|| text.get(..=scheme.len()).unwrap_or(scheme))
}

/// A `file:` link in the form [`Location::read`] reads, `file://host/path`:
/// RFC 8089's `file:/path`, which has no authority, written with an empty
/// one.
fn resolved_file(address: &str) -> String {
    let rest = address.get("file:".len()..).unwrap_or_default();
    if rest.starts_with("//") {
        address.to_owned()
    } else {
        format!("file://{rest}")
    }
}

/// The file a relative hyperlink `reference` names in `directory`.
fn relative(reference: &str, directory: &Location, hostname: &str) -> Result<Link, Refusal> {
    if !directory.is_local(hostname) {
        return Err(Refusal::OtherHost(directory.host().to_owned()));
    }
    let joined = if reference.starts_with('/') {
        reference.to_owned()
    } else {
        format!(
            "{}/{reference}",
            escaped(directory.path().as_os_str().as_bytes())
        )
    };
    let mut segments: Vec<&str> = Vec::new();
    for segment in joined.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            segment => segments.push(segment),
        }
    }
    let location = Location::read(&format!("file:///{}", segments.join("/")))
        .map_err(|_| Refusal::Malformed)?;
    Ok(Link::File(location.path().to_path_buf()))
}
