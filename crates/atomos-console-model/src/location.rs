// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `src/kgx-file-closures.h`; ported to Rust, the directory read first by
//! atomos's one reader of a `file` URI.
//!
//! Where a shell is: the working directory it reports with the escape
//! sequence OSC 7, read as the `file` URI it is (RFC 8089) and held to
//! what a working directory can be.
//!
//! A shell that sources VTE's integration script (`vte.sh`), and many
//! others, write `ESC ] 7 ; file://<host><path> ST` after each command.
//! VTE frames the sequence and hands its text on as the terminal's
//! current directory; upstream gives that text to `g_file_new_for_uri`
//! and uses the result as the next tab's directory and the subtitle
//! (`kgx-tab.c`, `kgx-pages.c`). Here it is read before anything uses it,
//! because what a program prints is not to be trusted: a program on a
//! remote host, a file `cat` shows, can write the sequence. The URI is
//! read by atomos's one reader of a `file` URI (`atomos_uri::file`,
//! decision 0366), which refuses a query or a fragment (`?`, `#`) no
//! directory has, a malformed escape, an escaped slash and a zero byte;
//! on top of it, a text is refused unless it is one absolute, normalised
//! path:
//!
//! - the scheme is `file`, in any case, and an authority follows (`//`);
//! - the host is empty, `localhost` or a host name or address -- letters,
//!   digits, `.`, `-` and `_`, or an IPv6 address in brackets, at most
//!   [`MAX_HOST`] bytes -- whatever machine it names;
//! - the path is absolute, percent-decoded to bytes as RFC 3986 section
//!   2.1 has it, with no `..` and no control character before decoding;
//! - `.` segments and repeated slashes are removed, so that what a new tab
//!   starts in is the normalised path systemd's `WorkingDirectory=`
//!   requires;
//! - the whole text is at most [`MAX_LENGTH`] bytes, the bound VTE puts on
//!   an OSC 8 URI applied twice over, which no real directory reaches.
//!
//! Whether the directory is on this machine is the host's to say
//! ([`Location::is_local`]); the subtitle shows the home directory as `~`
//! ([`Location::abbreviated`]), as upstream's does.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use atomos_uri::file::{self, Host};

/// The longest text read as a location, in bytes.
pub const MAX_LENGTH: usize = 4096;

/// The longest host name, in bytes: a DNS name's 253 characters, which
/// every address written in brackets fits in as well.
pub const MAX_HOST: usize = 253;

/// Why a text is no location.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// It is longer than [`MAX_LENGTH`].
    #[error("the location is longer than {MAX_LENGTH} bytes")]
    TooLong,
    /// It is no `file://` URI.
    #[error("the location is no file URI")]
    NotFile,
    /// Its host is longer than [`MAX_HOST`] or holds a character no host
    /// name or address has.
    #[error("the location's host is no host name")]
    Host,
    /// Its path is not absolute.
    #[error("the location's path is not absolute")]
    Relative,
    /// It holds a control character, a query or a fragment, an escape
    /// that is not two hexadecimal digits, or one that decodes to NUL or
    /// to a slash.
    #[error("the location holds what no path may")]
    Character,
    /// Its path climbs out of a directory (`..`).
    #[error("the location's path climbs out of a directory")]
    Climbs,
}

/// A working directory as a shell reported it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Location {
    host: String,
    path: PathBuf,
}

impl Location {
    /// The location `text` reports.
    ///
    /// # Errors
    ///
    /// [`Refusal`] where `text` is not one absolute, normalised `file`
    /// URI.
    pub fn read(text: &str) -> Result<Self, Refusal> {
        if text.len() > MAX_LENGTH {
            return Err(Refusal::TooLong);
        }
        if text.chars().any(char::is_control) {
            return Err(Refusal::Character);
        }
        let uri = file::read(text).map_err(|error| match error {
            file::Error::Scheme { .. } => Refusal::NotFile,
            file::Error::Host { .. } => Refusal::Host,
            file::Error::Relative { .. } => Refusal::Relative,
            file::Error::Delimiter { .. }
            | file::Error::Escape { .. }
            | file::Error::Slash { .. }
            | file::Error::Zero { .. } => Refusal::Character,
        })?;
        // OSC 7 names the host: `file://`, never RFC 8089's `file:/path`.
        if !text
            .get("file:".len()..)
            .is_some_and(|rest| rest.starts_with("//"))
        {
            return Err(Refusal::NotFile);
        }
        let host = match uri.host {
            Host::Local => String::new(),
            Host::Named(host) if host.len() <= MAX_HOST && host.chars().all(is_host_character) => {
                host.to_ascii_lowercase()
            }
            Host::Named(_) => return Err(Refusal::Host),
        };
        let path = normalised(uri.path.as_os_str().as_bytes())?;
        Ok(Self { host, path })
    }

    /// The host the shell named, in lower case; empty where it named none
    /// or `localhost`.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The directory, absolute and normalised.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the directory is on this machine, called `hostname`: the
    /// shell named no host, `localhost`, or this machine's name, compared
    /// without regard to case.
    #[must_use]
    pub fn is_local(&self, hostname: &str) -> bool {
        self.host.is_empty() || self.host.eq_ignore_ascii_case(hostname)
    }

    /// The directory as the subtitle shows it: `~` for `home` and `~/...`
    /// below it, else the whole path; bytes that are no UTF-8 shown as
    /// U+FFFD.
    #[must_use]
    pub fn abbreviated(&self, home: &Path) -> String {
        match self.path.strip_prefix(home) {
            Ok(below) if home.is_absolute() && below.as_os_str().is_empty() => "~".to_owned(),
            Ok(below) if home.is_absolute() => format!("~/{}", below.to_string_lossy()),
            _ => self.path.to_string_lossy().into_owned(),
        }
    }
}

/// Whether `character` may stand in a host: a DNS name's, an IPv4
/// address's, or an IPv6 address's in brackets (whose form the reader of
/// the URI holds).
fn is_host_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_' | ':' | '[' | ']')
}

/// The absolute path `bytes` name, its repeated slashes and `.` segments
/// removed.
fn normalised(bytes: &[u8]) -> Result<PathBuf, Refusal> {
    let mut path = OsString::from("/");
    let mut first = true;
    for segment in bytes.split(|byte| *byte == b'/').skip(1) {
        match segment {
            b"" | b"." => {}
            b".." => return Err(Refusal::Climbs),
            segment => {
                if !first {
                    path.push("/");
                }
                path.push(std::ffi::OsStr::from_bytes(segment));
                first = false;
            }
        }
    }
    Ok(PathBuf::from(path))
}
