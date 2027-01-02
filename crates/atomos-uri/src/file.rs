// SPDX-License-Identifier: MIT OR Apache-2.0

//! A `file` URI (RFC 8089): `file:`, an authority after `//` or none, and
//! an absolute path, percent-encoded (RFC 3986 section 2.1, [`percent`]).
//!
//! [`write()`] writes a path as GLib's `g_filename_to_uri` writes one, so
//! that the desktop's programs and GIO name one file by one URI: ASCII's
//! letters and digits and `!$&'()*+,-./:=@_~` bare ([`PATH`]), every other
//! byte escaped in upper case, and no host. A relative path names no file
//! of its own -- only one below whatever folder it is taken in -- and is
//! refused ([`NotAbsolute`]), as GLib refuses it.
//!
//! [`read`] reads one strictly and hands the caller what it names, the
//! host ([`Host`]) and the path's bytes; whether a named host is this
//! machine, and whether a path is one the caller opens, are the caller's
//! to decide. It refuses, naming the byte where it fails:
//!
//! - a scheme other than `file`, in any case, and a path that is not
//!   absolute -- `file:a`, or an authority with nothing after it;
//! - a query or a fragment, `?` or `#`: RFC 8089's grammar has neither,
//!   and a path that holds one writes it escaped;
//! - a malformed escape (RFC 3986 section 2.1), an escape of a slash,
//!   which would join two segments into one name, and a zero byte,
//!   escaped or not, which no path holds;
//! - a host that is not empty, `localhost`, a registered name of RFC
//!   3986's characters (section 3.2.2, without escapes) or an IPv6 address
//!   in brackets -- no user, no port.
//!
//! Every other byte of the path is a byte of the path, escaped or not, as
//! GLib's `g_filename_from_uri` reads it: a caller that holds a URI to one
//! spelling compares it with what [`write()`] writes. GLib holds a host to
//! a DNS name, refusing an address, and drops a query and a fragment;
//! here an address is a host the caller is handed, and a query and a
//! fragment are refused, the caller dropping them first where its own
//! format does.

use std::ffi::OsString;
use std::net::Ipv6Addr;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};

use crate::percent::{self, Bare};

/// What a `file` URI's path leaves bare: `g_filename_to_uri`'s set --
/// ASCII's letters and digits and `!$&'()*+,-./:=@_~`, RFC 3986's
/// characters of a path but `;`.
pub const PATH: Bare = percent::ALPHANUMERIC.with(b"!$&'()*+,-./:=@_~");

/// What a registered name holds (RFC 3986 section 3.2.2), escapes aside:
/// the unreserved characters and the sub-delimiters.
const REGISTERED_NAME: Bare = percent::UNRESERVED.with(b"!$&'()*+,;=");

/// A `file` URI read: where the file is, and its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uri {
    /// The machine the URI names.
    pub host: Host,
    /// The path, absolute, its escapes decoded; neither made lexical nor
    /// checked against the file system.
    pub path: PathBuf,
}

/// The machine a `file` URI names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    /// This machine: no authority, an empty one, or `localhost` in any
    /// case (RFC 8089 section 2).
    Local,
    /// Another name, as written: a registered name or an IPv6 address in
    /// brackets, which may still be this machine's own.
    Named(String),
}

atomos_error::error! {
    /// Why a text is no `file` URI.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// It does not begin with `file:`.
        #[error("a file URI begins with `file:`, and at byte {offset} this one does not")]
        Scheme {
            /// The first byte that differs from `file:` in any case, or the
            /// text's length where it is shorter.
            offset: usize,
        },
        /// Its path is not absolute.
        #[error("a file URI's path is absolute, and at byte {offset} it is not")]
        Relative {
            /// Where the path begins, or would.
            offset: usize,
        },
        /// Its host is no registered name or IPv6 address in brackets.
        #[error("the host at byte {offset} is no host name or address")]
        Host {
            /// Where the host begins.
            offset: usize,
        },
        /// It holds a `?` or a `#`.
        #[error("a file URI has no query or fragment, and byte {offset} begins one")]
        Delimiter {
            /// Where the `?` or the `#` stands.
            offset: usize,
        },
        /// A `%` is not followed by two hexadecimal digits.
        #[error("the `%` at byte {offset} is not followed by two hexadecimal digits")]
        Escape {
            /// Where the `%` stands.
            offset: usize,
        },
        /// An escape stands for a slash, which only parts the path's segments.
        #[error("the escape at byte {offset} is a slash, which only parts a path's segments")]
        Slash {
            /// Where the escape stands.
            offset: usize,
        },
        /// A zero byte, escaped or not, which no path holds.
        #[error("byte {offset} is a zero byte, escaped or not, which no path holds")]
        Zero {
            /// Where it, or its escape, stands.
            offset: usize,
        },
    }
}

atomos_error::error! {
    /// Why a path has no `file` URI: it is not absolute
    /// (`g_filename_to_uri`'s `G_CONVERT_ERROR_NOT_ABSOLUTE_PATH`).
    #[error("a file URI names an absolute path, and this path is relative")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NotAbsolute;
}

/// A `file` URI's scheme and its colon.
const SCHEME: &str = "file:";

/// The host and path of the `file` URI `text`.
///
/// # Errors
///
/// An [`Error`] naming the byte where `text` is no `file` URI.
pub fn read(text: &str) -> Result<Uri, Error> {
    let same = text
        .bytes()
        .zip(SCHEME.bytes())
        .take_while(|(written, wanted)| written.eq_ignore_ascii_case(wanted))
        .count();
    if same < SCHEME.len() {
        return Err(Error::Scheme { offset: same });
    }
    if let Some(offset) = text.find('\0') {
        return Err(Error::Zero { offset });
    }
    if let Some(offset) = text.find(['?', '#']) {
        return Err(Error::Delimiter { offset });
    }
    let rest = &text[SCHEME.len()..];
    let (host, start) = match rest.strip_prefix("//") {
        Some(authority) => {
            let start = SCHEME.len() + 2;
            let end = authority
                .find('/')
                .ok_or(Error::Relative { offset: text.len() })?;
            (host(&authority[..end], start)?, start + end)
        }
        None => (Host::Local, SCHEME.len()),
    };
    let path = &text[start..];
    if !path.starts_with('/') {
        return Err(Error::Relative { offset: start });
    }
    // One pass: each escape decoded by the one decoder and judged at once,
    // the first escape refused the one said.
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte != b'%' {
            decoded.push(byte);
            at += 1;
            continue;
        }
        let offset = start + at;
        let escape = &bytes[at..bytes.len().min(at + 3)];
        percent::read_into(escape, &mut decoded).map_err(|_| Error::Escape { offset })?;
        match decoded.last() {
            Some(b'/') => return Err(Error::Slash { offset }),
            Some(0) => return Err(Error::Zero { offset }),
            _ => at += 3,
        }
    }
    Ok(Uri {
        host,
        path: PathBuf::from(OsString::from_vec(decoded)),
    })
}

/// The host `text`, which begins at byte `offset` of the URI.
fn host(text: &str, offset: usize) -> Result<Host, Error> {
    if text.is_empty() || text.eq_ignore_ascii_case("localhost") {
        return Ok(Host::Local);
    }
    let named = match text
        .strip_prefix('[')
        .and_then(|inside| inside.strip_suffix(']'))
    {
        Some(address) => address.parse::<Ipv6Addr>().is_ok(),
        None => text.bytes().all(|byte| REGISTERED_NAME.contains(byte)),
    };
    if named {
        Ok(Host::Named(text.to_owned()))
    } else {
        Err(Error::Host { offset })
    }
}

/// The `file` URI of `path`, as `g_filename_to_uri` writes it with no
/// host: `file://`, then the path with every byte outside [`PATH`]
/// escaped. A zero byte, which no path holds, is written `%00`, which
/// [`read`] refuses.
///
/// # Errors
///
/// [`NotAbsolute`] for a relative path, which `g_filename_to_uri` refuses
/// too: which file it names depends on the folder it is taken in.
pub fn write(path: &Path) -> Result<String, NotAbsolute> {
    if !path.is_absolute() {
        return Err(NotAbsolute);
    }
    Ok(format!(
        "file://{}",
        percent::write(path.as_os_str().as_bytes(), PATH)
    ))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};

    use super::{Error, Host, Uri, read};

    /// Verifies: REQ-FORMAT-248. Technique: partition, each form of the
    /// authority. Oracle: specification, RFC 8089 section 2.
    #[test]
    fn a_host_is_this_machine_where_it_is_empty_localhost_or_absent() {
        let at = |text: &str| read(text).map(|uri| uri.host);
        assert_eq!(at("file:///etc"), Ok(Host::Local));
        assert_eq!(at("file:/etc"), Ok(Host::Local));
        assert_eq!(at("FILE://LocalHost/etc"), Ok(Host::Local));
        assert_eq!(
            at("file://Laptop/etc"),
            Ok(Host::Named("Laptop".to_owned()))
        );
        assert_eq!(
            at("file://192.168.1.1/etc"),
            Ok(Host::Named("192.168.1.1".to_owned()))
        );
        assert_eq!(at("file://[::1]/etc"), Ok(Host::Named("[::1]".to_owned())));
        assert_eq!(
            at("file://a_b.c-d~!$&'()*+,;=/x"),
            Ok(Host::Named("a_b.c-d~!$&'()*+,;=".to_owned()))
        );
    }

    /// Verifies: REQ-FORMAT-247. Technique: partition, each host RFC 3986
    /// does not allow a file URI. Oracle: specification, RFC 8089
    /// section 2 and RFC 3986 section 3.2.2.
    #[test]
    fn a_host_of_no_name_or_address_is_refused_where_it_begins() {
        for text in [
            "file://ho st/x",
            "file://user@host/x",
            "file://host:80/x",
            "file://h%61/x",
            "file://h\u{e4}st/x",
            "file://[::g]/x",
            "file://[v1.x]/x",
            "file://[::1/x",
        ] {
            assert_eq!(read(text), Err(Error::Host { offset: 7 }), "{text}");
        }
    }

    /// Verifies: REQ-FORMAT-248. Technique: partition, the path's bytes
    /// escaped and bare. Oracle: specification, RFC 3986 section 2.1.
    #[test]
    fn the_path_is_its_bytes_decoded_and_nothing_else() {
        let uri = read("file:///a%20b/%C3%A9 c/%ff//./..").expect("a file URI");
        assert_eq!(
            uri,
            Uri {
                host: Host::Local,
                path: PathBuf::from(OsStr::from_bytes(b"/a b/\xc3\xa9 c/\xff//./..")),
            }
        );
        assert_eq!(
            read("file:////x").map(|uri| uri.path),
            Ok(PathBuf::from("//x"))
        );
        assert_eq!(read("file:/").map(|uri| uri.path), Ok(PathBuf::from("/")));
        assert_eq!(
            read("file://h/a%25").map(|uri| uri.path),
            Ok(Path::new("/a%").to_path_buf())
        );
    }
}
